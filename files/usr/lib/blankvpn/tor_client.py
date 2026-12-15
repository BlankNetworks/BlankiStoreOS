"""Isolated native Tor client settings and authenticated bootstrap status."""
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import socket
import subprocess

DATA = Path("/etc/blankvpn-tor/client")
CACHE = Path("/var/run/blankvpn-tor-client/cache")
SOCKS = 45950
USER = "tor"


def socks_ready(host="127.0.0.1", port=SOCKS):
    """Confirm that the listener responds as an unauthenticated Tor SOCKS5 proxy."""
    try:
        with socket.create_connection((host, port), timeout=0.75) as connection:
            connection.settimeout(0.75)
            connection.sendall(b"\x05\x01\x00")
            reply = b""
            while len(reply) < 2:
                part = connection.recv(2 - len(reply))
                if not part:
                    return False
                reply += part
            return reply == b"\x05\x00"
    except (OSError, ValueError):
        return False


def country(value):
    value = str(value or "").strip().lower()
    if value and not re.fullmatch("[a-z]{2}", value):
        raise ValueError("Choose Automatic or enter a two-letter country code.")
    return value


def lan():
    try:
        raw = subprocess.run(["ubus", "call", "network.interface.lan", "status"], capture_output=True,
                             check=True, timeout=3)
        state = json.loads(raw.stdout)
        for row in state.get("ipv4-address", []) if state.get("up") else ():
            addr = ipaddress.IPv4Interface("%s/%s" % (row["address"], row["mask"]))
            if not addr.ip.is_unspecified and not addr.ip.is_loopback and addr.network.prefixlen > 0:
                return str(addr.ip), str(addr.network)
    except (KeyError, ValueError, subprocess.SubprocessError, OSError):
        pass
    return "", ""


def command(binary, directory, state, server):
    try:
        user = pwd.getpwnam(USER)
    except KeyError:
        raise ValueError("Install the native tor package and its tor service account.") from None
    for path in (DATA, CACHE):
        path.parent.mkdir(mode=0o711, parents=True, exist_ok=True)
        if path.parent.is_symlink() or path.parent.stat().st_uid != 0:
            raise ValueError("Invalid Tor state parent directory.")
        path.parent.chmod(0o711)
        path.mkdir(mode=0o700, exist_ok=True)
        if path.is_symlink() or not path.is_dir():
            raise ValueError("Invalid Tor state directory.")
        os.chown(path, user.pw_uid, user.pw_gid)
        path.chmod(0o700)
    policy = ["accept 127.0.0.1"]
    conf = ["ClientOnly 1", "RunAsDaemon 0", "User " + USER, "DataDirectory " + str(DATA),
            "CacheDirectory " + str(CACHE), "SocksPort 127.0.0.1:%d" % SOCKS,
            "DNSPort 127.0.0.1:%d" % state["dns_port"],
            "ControlPort 127.0.0.1:%d" % state["control_port"], "CookieAuthentication 1",
            "CookieAuthFile " + str(DATA / "control.cookie"), "Log err stderr"]
    if server.get("lan_socks"):
        ip, net = lan()
        if not ip:
            raise ValueError("The selected LAN has no active IPv4 address for Tor SOCKS.")
        conf.append("SocksPort %s:%d" % (ip, SOCKS))
        policy.append("accept " + net)
        state["lan_host"] = ip
        state["lan_subnet"] = net
    conf.append("SocksPolicy " + ",".join(policy + ["reject *"]))
    region = country(server.get("country"))
    if region:
        if not Path("/usr/share/tor/geoip").is_file():
            raise ValueError("Install tor-geoip to select a Tor exit country.")
        conf.extend(["ExitNodes {" + region + "}", "GeoIPFile /usr/share/tor/geoip",
                     "GeoIPv6File /usr/share/tor/geoip6"])
    path = directory / "torrc"
    with open(path, "w", opener=lambda p, f: os.open(p, f, 0o600)) as fp:
        fp.write("\n".join(conf) + "\n")
    return [binary, "--defaults-torrc", "/dev/null", "-f", str(path)]


def details(state):
    info = {"ready": False, "bootstrap": None, "socks_ready": False, "lan_host": "", "lan_port": SOCKS,
            "local_host": "127.0.0.1", "local_port": SOCKS}
    if not state.get("control_port"):
        return info
    try:
        cookie = (DATA / "control.cookie").read_bytes()
        if len(cookie) != 32:
            return info
        with socket.create_connection(("127.0.0.1", state["control_port"]), timeout=1.5) as sock:
            with sock.makefile("rb") as reader:
                sock.sendall(b"AUTHENTICATE " + cookie.hex().encode() + b"\r\n")
                if not reader.readline(1024).startswith(b"250 "):
                    return info
                sock.sendall(b"GETINFO status/bootstrap-phase\r\n")
                value = reader.readline(4096)
                match = re.search(rb"\bPROGRESS=(\d{1,3})\b", value)
                if match:
                    info["bootstrap"] = int(match[1])
                    info["socks_ready"] = socks_ready()
                    info["ready"] = info["bootstrap"] == 100 and info["socks_ready"]
                    info["lan_host"] = state.get("lan_host", "")
    except (ValueError, OSError):
        pass
    return info
