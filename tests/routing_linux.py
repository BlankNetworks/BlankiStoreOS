"""Privileged Linux integration, with stand-ins for netifd and firewall4's include point."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, os.environ.get("BLANKVPN_TEST_LIB", str(ROOT / "files/usr/lib/blankvpn")))
import routing as r
import proxies
import state

roles = ("router", "client", "wan", "west", "east", "tailscale0")
# Globally routable addresses confined to these test namespaces exercise the
# production cache's public-address filter without contacting the internet.
service_ip = ("142.185.8.140", "142.185.8.141", "142.185.8.144")
dns_answers = dict(zip(("wan", "west", "east"), service_ip))
# A numeric-only listener avoids HTTPServer.server_bind() performing a reverse
# DNS lookup before listen(), which can stall for minutes on an offline peer.
fake_http = """import socket
import sys
body = sys.argv[1].encode()
with socket.socket() as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('0.0.0.0', 8080))
    server.listen(16)
    while True:
        conn, _ = server.accept()
        with conn:
            conn.settimeout(2)
            try:
                if conn.recv(1024).startswith(b'GET '):
                    conn.sendall(b'HTTP/1.0 200 OK\\r\\nContent-Length: ' + str(len(body)).encode() + b'\\r\\n\\r\\n' + body)
            except OSError:
                pass
"""
lookup = """import socket
import sys
name = (sys.argv[2] if len(sys.argv) > 2 else 'video.test').split('.')
qname = b''.join(bytes([len(label)]) + label.encode() for label in name)
pkt = bytes.fromhex('123401000001000000000000') + qname + bytes.fromhex('0000010001')
dest = (sys.argv[1] if len(sys.argv) > 1 else '8.8.8.8', 53)
if len(sys.argv) > 3 and sys.argv[3] == 'tcp':
    with socket.create_connection(dest, timeout=3) as s:
        s.sendall(len(pkt).to_bytes(2,'big') + pkt)
        with s.makefile('rb') as stream:
            reply = stream.read(int.from_bytes(stream.read(2),'big'))
else:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(pkt,dest)
        reply=s.recv(2048)
assert int.from_bytes(reply[6:8],'big')>0
print(socket.inet_ntoa(reply[-4:]))
"""


def sh(*args, check=True):
    return subprocess.run(args, check=check, text=True, capture_output=True, timeout=15)


def ns(label):
    return os.environ["BLANKVPN_TEST_NS"] + "-" + label


def at(label, *args):
    return ["ip", "netns", "exec", ns(label), *args]


def fixture(tmp):
    os.environ["BLANKVPN_TEST_NS"] = f"bv-{os.getpid()}"
    procs = []
    added = []
    peers = {}
    try:
        for role in roles:
            sh("ip", "netns", "add", ns(role))
            added.append(role)
            sh("ip", "-n", ns(role), "link", "set", "lo", "up")
        for index, role in enumerate(roles[1:], 1):
            addr = f"10.211.{index}."
            sh("ip", "-n", ns("router"), "link", "add", role, "type", "veth", "peer", "name", "edge", "netns", ns(role))
            for end, dev, suffix in (("router", role, "1"), (role, "edge", "2")):
                sh("ip", "-n", ns(end), "addr", "add", addr + suffix + "/24", "dev", dev)
                sh("ip", "-n", ns(end), "link", "set", dev, "up")
            sh("ip", "-n", ns(role), "route", "add", "default", "via", addr + "1")
            if role in ("client", "tailscale0"):
                continue
            for ip in service_ip:
                sh("ip", "-n", ns(role), "addr", "add", ip + "/32", "dev", "lo")
            procs.append(subprocess.Popen(at(role, sys.executable, "-c", fake_http, role)))
            procs.append(subprocess.Popen(at(role, "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null",
                                              "--no-resolv", "--no-hosts", "--pid-file=",
                                              "--host-record=video.test,base.test," + dns_answers[role])))
            peers[role] = procs[-2:]
        for role, daemons in peers.items():
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if any(proc.poll() is not None for proc in daemons):
                    raise RuntimeError(f"{role} fixture HTTP or DNS daemon exited during startup")
                probe = sh(*at(role, "curl", "-fsS", "--noproxy", "*", "--max-time", "1",
                               "http://127.0.0.1:8080/"), check=False)
                if probe.stdout == role and not probe.returncode:
                    dns = sh(*at(role, sys.executable, "-c", lookup, "127.0.0.1"), check=False)
                    if not dns.returncode and dns.stdout.strip() == dns_answers[role]:
                        break
                time.sleep(.1)
            else:
                raise RuntimeError(f"{role} fixture HTTP and DNS did not become ready on loopback")
        sh("ip", "-n", ns("router"), "route", "add", "default", "via", "10.211.2.2")
        sh(*at("router", "sysctl", "-qw", "net.ipv4.ip_forward=1"))
        # Multihomed test peers return the same public addresses. Linux strict
        # RPF is intentionally disabled, as it is on an OpenWrt policy router.
        for dev in ("all", "default", *roles[1:]):
            sh(*at("router", "sysctl", "-qw", f"net.ipv4.conf.{dev}.rp_filter=0"))
        subprocess.run(at("router", sys.executable, __file__, "--router", tmp), check=True)
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            proc.wait(timeout=5)
        for role in reversed(added):
            sh("ip", "netns", "del", ns(role), check=False)


def inside(tmp):
    r.RUN = Path(tmp) / "routing"
    r.ETC = Path(tmp) / "etc"
    r.FORWARD = Path(tmp) / "forward-blankvpn.nft"
    state.RUN = Path(tmp) / "state"
    with proxies._pinned_vpn_route("west", "142.185.8.140"):
        selected = sh("ip", "-4", "route", "get", "142.185.8.140", "oif", "west")
        blocked = sh("ip", "-4", "route", "get", "142.185.8.141", "oif", "west", check=False)
        assert "dev west" in selected.stdout and (blocked.returncode != 0 or "dev west" in blocked.stdout), \
            ("A bound subscription socket must stay on the VPN interface without WAN fallback: " +
             repr((selected.stdout, selected.stderr, blocked.returncode, blocked.stdout, blocked.stderr,
                   sh("ip", "-4", "rule", "show").stdout)))
    assert not any(row.get("priority") in (3996, 3997) and row.get("oif") == "west"
                   for row in r.ip_json("-4", "rule")), "Subscription probe rules survived cleanup."
    original = r.command

    def platform(args, **kwargs):
        if args[0] == "ubus":
            return subprocess.CompletedProcess(args, 0, json.dumps({"l3_device": "client"}), "")
        if args[:2] == ["fw4", "network"]:
            return subprocess.CompletedProcess(args, 0, "lan\n", "")
        if args[:2] == ["fw4", "reload"]:
            upstream = Path(os.environ.get("BLANKVPN_TEST_NFT", str(ROOT / "files/usr/share/nftables.d")))
            def snippet(name):
                return ((upstream / name / "72-blankvpn.nft").read_text()
                        .replace("/etc/blankvpn/", str(r.ETC) + "/")
                        .replace("/var/run/blankvpn/", tmp + "/"))
            ruleset = f"""add table inet fw4
flush table inet fw4
table inet fw4 {{
{snippet("table-pre")}
chain forward {{
type filter hook forward priority filter; policy drop;
{snippet("chain-pre/forward")}
ct state established,related accept
iifname "client" oifname "wan" accept
}}
chain input {{
type filter hook input priority filter; policy accept;
{snippet("chain-pre/input")}
}}
}}
{snippet("ruleset-post")}
"""
            return original(["nft", "-f", "-"], data=ruleset)
        return original(args, **kwargs)

    def expect(ip, wanted, source=None):
        proc = sh(*at("client", "curl", "-fsS", "--noproxy", "*", "--connect-timeout", "1",
                      "--max-time", "2", *(["--interface", source] if source else []), f"http://{ip}:8080"), check=False)
        if wanted is None:
            assert proc.returncode != 0, f"Unexpected egress {proc.stdout}"
        else:
            assert proc.returncode == 0 and proc.stdout == wanted, (ip, wanted, proc.stdout, proc.stderr)

    cfg = {"enabled": True, "network": {"coverage": "whole", "interfaces": ["lan"], "mode": "combined",
            "server": "a", "kill_switch": True}, "lists": [{"id": "media", "domains": ["*.video.test"],
            "cidrs": [service_ip[1]], "server": "b"}]}
    exits = {"a": {"ready": True, "device": "west", "gateway": "10.211.3.2", "dns": "10.211.3.2"},
             "b": {"ready": True, "device": "east", "gateway": "10.211.4.2", "dns": "10.211.4.2"}}
    def dns_answer(role, name, proto="udp"):
        # dnsmasq can have a PID before its socket accepts the first query.
        for attempt in range(3):
            answer = sh(*at(role, sys.executable, "-c", lookup, "8.8.8.8", name, proto), check=False)
            if answer.returncode == 0:
                return answer.stdout.strip()
            if attempt < 2:
                time.sleep(.2)
        raise AssertionError(f"{role} {proto} DNS did not become ready: {answer.stderr[-400:]}")

    with patch.object(r, "command", platform):
        platform(["fw4", "reload"])
        try:
            expect(service_ip[0], "wan")
            cfg["tailscale_network"] = dict(cfg["network"], enabled=True, interfaces=["tailscale0"])
            r.apply(cfg, exits)
            for scope in ("client", "tailscale0"):
                for proto in ("udp", "tcp"):
                    assert dns_answer(scope, "base.test", proto) == dns_answers["west"]
                    assert dns_answer(scope, "video.test", proto) == dns_answers["east"]
            expect(service_ip[0], "west")
            expect(service_ip[1], "east")
            assert sh(*at("client", sys.executable, "-c", lookup)).stdout.strip() == service_ip[2]
            expect(service_ip[2], "east")
            r.snapshot_learned()
            assert (r.ETC / r.LEARNED_CACHE).is_file()
            r.stop(keep_guard=True)
            platform(["fw4", "reload"])
            r.apply(cfg, exits)
            # Neither client resolves video.test again after the simulated reboot.
            expect(service_ip[2], "east")
            tail = sh(*at("tailscale0", "curl", "-fsS", "--noproxy", "*", "--max-time", "2",
                          f"http://{service_ip[2]}:8080"))
            assert tail.stdout == "east", tail
            saved = r.process_id(r.DNS_BASE)
            r.apply(cfg, exits)
            assert saved and saved == r.process_id(r.DNS_BASE)
            expect(service_ip[2], "east")
            platform(["fw4", "reload"])
            assert not r.intact()
            expect(service_ip[0], None)
            r.apply(cfg, exits)
            assert r.intact()
            expect(service_ip[0], "west")
            # Two source addresses on the isolated client link model a selected and an unassigned device.
            second = "10.211.1.3"
            sh(*at("client", "ip", "addr", "add", second + "/24", "dev", "edge"))
            cfg["network"]["coverage"] = "devices"
            cfg["devices"] = [{"interface": "lan", "ip": "10.211.1.2", "mode": "full",
                               "server": "a", "kill_switch": True}]
            r.apply(cfg, exits)
            expect(service_ip[0], "west", "10.211.1.2")
            expect(service_ip[0], "wan", second)
            cfg["devices"][0]["mode"] = "blocked"
            r.apply(cfg, exits)
            expect(service_ip[0], None, "10.211.1.2")
            expect(service_ip[0], "wan", second)
            cfg["network"]["coverage"] = "whole"
            cfg["devices"] = []
            r.apply(cfg, exits)
            # The ip rule's unreachable default prevents a WAN fallthrough even
            # before the supervisor has noticed the disappearance of the link.
            sh("ip", "link", "del", "west")
            expect(service_ip[0], None)
            exits["a"]["ready"] = False
            r.apply(cfg, exits)
            expect(service_ip[0], None)
            expect(service_ip[1], "east")
            cfg["network"]["kill_switch"] = False
            r.apply(cfg, exits)
            expect(service_ip[0], "wan")
            exits["b"]["ready"] = False
            r.apply(cfg, exits)
            for scope in ("client", "tailscale0"):
                assert sh(*at(scope, sys.executable, "-c", lookup), check=False).returncode != 0
            expect(service_ip[1], None)
            cfg["network"]["mode"] = "blocked"
            r.apply(cfg, exits)
            expect(service_ip[0], None)
            r.stop(keep_guard=True)
            platform(["fw4", "reload"])
            expect(service_ip[0], None)
        finally:
            r.stop()
        expect(service_ip[0], "wan")
        assert not r.table_objects()
        assert not any(4100 < row.get("priority", 0) < 4355 for row in r.ip_json("-4", "rule"))
        print("Verified direct and per-device routing, device blocking, CIDR and DNS overrides, both kill-switch outcomes, and cleanup")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--router":
        inside(sys.argv[2])
    else:
        with tempfile.TemporaryDirectory() as tmp:
            fixture(tmp)
