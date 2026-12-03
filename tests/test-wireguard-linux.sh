#!/bin/sh
# Run as root; all networking is confined to two temporary namespaces.
set -eu
cd "$(dirname "$0")/.."
test "$(id -u)" = 0
umask 077
work=$(mktemp -d)
client="bvc-$$"
peer="bvp-$$"
cleanup() {
    ip netns del "$client" 2>/dev/null || :
    ip netns del "$peer" 2>/dev/null || :
    rm -rf "$work"
}
trap cleanup EXIT
ip netns add "$client"
ip netns add "$peer"
ip -n "$client" link add lan type veth peer name uplink
ip -n "$client" link set uplink netns "$peer"
ip -n "$client" address add 192.0.2.1/24 dev lan
ip -n "$peer" address add 192.0.2.2/24 dev uplink
ip -n "$client" link set lan up
ip -n "$peer" link set uplink up
ip -n "$client" link set lo up
ip -n "$peer" link set lo up
wg genkey > "$work/client.key"
wg genkey > "$work/peer.key"
wg pubkey < "$work/peer.key" > "$work/peer.pub"
client_pub=$(wg pubkey < "$work/client.key")
ip -n "$peer" link add tunnel type wireguard
ip netns exec "$peer" wg set tunnel private-key "$work/peer.key" listen-port 51820 peer "$client_pub" allowed-ips 10.65.0.2/32
ip -n "$peer" address add 10.65.0.1/24 dev tunnel
ip -n "$peer" link set tunnel up
ip netns exec "$client" env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=files/usr/lib/blankvpn python3 - "$work" <<'PY'
from pathlib import Path
import subprocess
import sys
import time
import providers

work = Path(sys.argv[1])
providers.RUN = work / "vpn-runtime"
p = {
    "privateKey": (work / "client.key").read_text().strip(),
    "publicKey": (work / "peer.pub").read_text().strip(),
    "port": 51820, "host": "192.0.2.2", "address": "10.65.0.2/32",
    "keepalive": 0, "dns": ["10.65.0.1"],
}
server = {"id": "test-wireguard", "type": "wireguard", "private": p, "dns": "10.65.0.1"}
dev = providers.device(server)
try:
    providers.start(server)
    for _ in range(40):
        if providers.start(server)["ready"]:
            break
        time.sleep(.25)
    assert providers.status(server)["ready"], "No WireGuard handshake"
    assert subprocess.check_output(["ip", "route", "show", "default"]) == b"", "VPN installed a global default"
    subprocess.run(["ip", "route", "add", "10.65.0.1/32", "dev", dev], check=True)
    subprocess.run(["ping", "-c", "1", "-W", "3", "-I", dev, "10.65.0.1"], check=True)
    assert providers.start(server)["ready"], "Repeat start lost the handshake"
finally:
    providers.stop(server)
    providers.stop(server)
assert not (providers.SYS / dev).exists()
PY

# A local TLS server pushes a default route and DNS. The imported client must
# accept its assigned tunnel address while keeping routing and system DNS private.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=Blank-Test-CA \
    -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
for side in server client; do
    if [ "$side" = server ]; then purpose=serverAuth; else purpose=clientAuth; fi
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=Blank-$side" \
        -keyout "$work/$side.pem" -out "$work/$side.req" 2>/dev/null
    printf '%s\n' 'basicConstraints = CA:FALSE' 'keyUsage = digitalSignature,keyEncipherment' \
        "extendedKeyUsage = $purpose" > "$work/$side.ext"
    openssl x509 -req -in "$work/$side.req" -CA "$work/ca.crt" -CAkey "$work/ca.key" \
        -CAcreateserial -out "$work/$side.crt" -days 1 -extfile "$work/$side.ext" 2>/dev/null
done
ip netns exec "$peer" openvpn --server 10.66.0.0 255.255.255.0 --topology subnet \
    --dev tun --proto udp --port 1194 --dh none --ca "$work/ca.crt" --cert "$work/server.crt" \
    --key "$work/server.pem" --push 'redirect-gateway def1' --push 'dhcp-option DNS 10.66.0.1' \
    --log "$work/server.log" &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || :; wait "$server_pid" 2>/dev/null || :; cleanup' EXIT
ip netns exec "$client" env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=files/usr/lib/blankvpn python3 - "$work" <<'PY'
from pathlib import Path
import json
import subprocess
import sys
import time
import providers

work = Path(sys.argv[1])
providers.RUN = work / "vpn-runtime"
profile = "client\ndev tun\nremote 192.0.2.2 1194\nproto udp4\nremote-cert-tls server\ndhcp-option DNS 10.66.0.1\n"
for field, filename in (("ca", "ca.crt"), ("cert", "client.crt"), ("key", "client.pem")):
    profile += f"<{field}>\n" + (work / filename).read_text().strip() + f"\n</{field}>\n"
cfg = {}
providers.action(cfg, "vpn_import", {"type": "openvpn", "provider": "other", "config": profile, "name": "Test TLS"})
row = cfg["servers"][0]
dev = providers.device(row)
try:
    providers.start(row)
    for _ in range(80):
        if providers.status(row)["ready"]:
            break
        time.sleep(.25)
    assert providers.status(row)["ready"], "TLS client did not acquire a tunnel address"
    assert providers._native(dev) == "tun", "Could not identify attached OpenVPN TUN owner"
    live_routes = json.loads(subprocess.check_output(["ip", "-j", "-4", "route", "show"]))
    assert all(r.get("dst") not in ("default", "0.0.0.0/1", "128.0.0.0/1", "10.66.0.0/24") for r in live_routes)
    subprocess.run(["ip", "route", "add", "10.66.0.1/32", "dev", dev], check=True)
    subprocess.run(["ping", "-c", "1", "-W", "3", "-I", dev, "10.66.0.1"], check=True)
    assert providers.start(row)["ready"]
finally:
    providers.stop(row)
    providers.stop(row)
assert not (providers.SYS / dev).exists()
PY
