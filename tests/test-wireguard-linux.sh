#!/bin/sh
# Run as root; all networking is confined to two temporary namespaces.
set -eu
cd "$(dirname "$0")/.."
test "$(id -u)" = 0
scenario=${1:-both}
case "$scenario" in both|wireguard|openvpn) ;; *) exit 2 ;; esac
export PYTHONPATH="${BLANKVPN_TEST_LIB:-$PWD/files/usr/lib/blankvpn}"
export PYTHONDONTWRITEBYTECODE=1
umask 077
work=$(mktemp -d)
client="bvc-$$"
peer="bvp-$$"
own_client=0
own_peer=0
cleanup() {
    if [ "$own_client" = 1 ]; then ip netns del "$client" 2>/dev/null || :; fi
    if [ "$own_peer" = 1 ]; then ip netns del "$peer" 2>/dev/null || :; fi
    rm -rf "$work"
}
trap cleanup EXIT
ip netns add "$client"
own_client=1
ip netns add "$peer"
own_peer=1
ip -n "$client" link add lan type veth peer name uplink
ip -n "$client" link set uplink netns "$peer"
ip -n "$client" address add 192.0.2.1/24 dev lan
ip -n "$peer" address add 192.0.2.2/24 dev uplink
ip -n "$client" link set lan up
ip -n "$peer" link set uplink up
ip -n "$client" link set lo up
ip -n "$peer" link set lo up
if [ "$scenario" != openvpn ]; then
wg genkey > "$work/client.key"
wg genkey > "$work/peer.key"
wg pubkey < "$work/peer.key" > "$work/peer.pub"
client_pub=$(wg pubkey < "$work/client.key")
ip -n "$peer" link add tunnel type wireguard
ip netns exec "$peer" wg set tunnel private-key "$work/peer.key" listen-port 51820 peer "$client_pub" allowed-ips 10.65.0.2/32
ip -n "$peer" address add 10.65.0.1/24 dev tunnel
ip -n "$peer" link set tunnel up
ip netns exec "$client" python3 - "$work" <<'PY'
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

fi
[ "$scenario" != wireguard ] || exit 0

# A local TLS server pushes a default route and DNS. The imported client must
# accept its assigned tunnel address while keeping routing and system DNS private.
/usr/bin/python3 - "$work" <<'PYKEYS'
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

work = Path(sys.argv[1])
now = datetime.now(timezone.utc)
for role in ("ca", "server", "client"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Blank-Test-" + role)])
    if role == "ca":
        issuer, signer = subject, key
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=role == "ca", path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False))
    if role == "ca":
        cert = cert.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    if role != "ca":
        usage = ExtendedKeyUsageOID.SERVER_AUTH if role == "server" else ExtendedKeyUsageOID.CLIENT_AUTH
        cert = cert.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        cert = cert.add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
    (work / (role + ".crt")).write_bytes(cert.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    (work / (role + ".pem")).write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
PYKEYS
ip netns exec "$peer" openvpn --server 10.66.0.0 255.255.255.0 --topology subnet \
    --dev tun --disable-dco --proto udp4 --port 1194 --dh none --ca "$work/ca.crt" --cert "$work/server.crt" \
    --key "$work/server.pem" --push 'redirect-gateway def1' --push 'dhcp-option DNS 10.66.0.1' \
    --verb 3 --log "$work/server.log" >"$work/server-stderr.log" 2>&1 &
server_pid=$!
server_cleanup() {
    code=$?
    # Only the temporary test server, never the system OpenVPN service.
    kill "$server_pid" 2>/dev/null || :
    wait "$server_pid" 2>/dev/null || :
    if [ "$code" -ne 0 ]; then
        for log in "$work/server-stderr.log" "$work/server.log" "$work/client.log"; do
            if [ -s "$log" ]; then echo "Fixture ${log##*/}:"; tail -n 32 "$log"; fi
        done
    fi
    cleanup
}
trap server_cleanup EXIT
for attempt in $(seq 1 12); do
    if grep -q 'Initialization Sequence Completed' "$work/server.log" 2>/dev/null; then break; fi
    if ! kill -0 "$server_pid" 2>/dev/null; then break; fi
    sleep 1
done
if ! grep -q 'Initialization Sequence Completed' "$work/server.log" 2>/dev/null; then
    echo "The test's OpenVPN server did not reach its UDP listener." >&2
    exit 1
fi
ip netns exec "$client" python3 - "$work" <<'PY'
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
# The Pi fixture has no syslog daemon in its private PID and mount namespaces.
# Redirect only this synthetic client's messages, preserving its generated config and process.
from unittest.mock import patch
popen = subprocess.Popen

def fixture_log(args, *rest, **kwargs):
    if args[:2] == ["openvpn", "--config"] and args[-2] == "--syslog":
        args = [*args[:-2], "--log", str(work / "client.log")]
    return popen(args, *rest, **kwargs)

try:
    with patch.object(subprocess, "Popen", fixture_log):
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
