"""Start per-exit loopback proxy cores and unprivileged-routing Linux TUN bridges."""
import copy
import hashlib
import json
import os
from pathlib import Path
import ipaddress
import re
from urllib.parse import urlsplit
import tor_client
import tor_access
import shutil
import signal
import socket
import subprocess
import tempfile
import time

BASE = Path("/var/run/blankvpn/proxies")
CORE_FLAGS = {"mihomo": "-v", "xray": "version", "sing-box": "version",
              "tun2socks": "--version", "tor": "--version"}
FORMAT = 6
TOR_FORMAT = 2


def _bin(name):
    if name not in CORE_FLAGS:
        raise ValueError("Unsupported proxy core.")
    for base in ("/usr/libexec/blankvpn", "/usr/bin", "/usr/sbin"):
        path = Path(base) / name
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    raise ValueError("Install the %s core for this router." % name)


def cores():
    results = []
    for name, flag in CORE_FLAGS.items():
        try:
            path = _bin(name)
            proc = subprocess.run([path, flag], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, timeout=5)
            version = (proc.stdout.strip().splitlines() or ["unknown"])[0][:120]
            results.append(dict(name=name, installed=proc.returncode == 0, version=version))
        except (OSError, subprocess.TimeoutExpired, ValueError):
            results.append(dict(name=name, installed=False, version=""))
    return results


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _key(server):
    return _digest(server["id"])[:12]


def _fingerprint(server):
    format_id = TOR_FORMAT if server["core"] == "tor" else FORMAT
    binary = None
    if server["core"] == "tor":
        try:
            info = Path(_bin("tor")).stat()
            binary = (info.st_ino, info.st_size, info.st_mtime_ns)
        except (OSError, ValueError):
            pass
    return _digest([format_id, server["id"], server["core"], server.get("config"), server.get("country"),
                    server.get("lan_socks"), server.get("dns_mode", "auto"), server.get("dns_custom", ""),
                    server.get("auto_dns", []), binary])


DNS_MODES = ("auto", "quad9", "google", "alibaba", "custom")


def custom_dns(value):
    if not isinstance(value, str):
        raise ValueError("Enter a DNS-over-HTTPS URL or an IPv4 address that supports DNS-over-HTTPS.")
    value = value.strip()
    try:
        if isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address):
            value = "https://%s/dns-query" % value
    except ValueError:
        pass
    if len(value) > 256 or re.search(r"[\x00-\x20\x7f#]", value) or not value.lower().startswith("https://"):
        raise ValueError("Enter a DNS-over-HTTPS URL or an IPv4 address that supports DNS-over-HTTPS.")
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
    except ValueError as error:
        raise ValueError("Enter a valid DNS-over-HTTPS URL.") from error
    if not host or not parsed.path or parsed.username or parsed.password or parsed.query or parsed.fragment or \
            (port is not None and not 1 <= port <= 65535) or not re.fullmatch(r"[A-Za-z0-9.-]+", host) or \
            any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
                for label in host.split(".")):
        raise ValueError("Enter a DNS-over-HTTPS URL with a hostname and path, without credentials, a query, or a fragment.")
    return value


def dns_selection(mode, custom=""):
    if mode not in DNS_MODES:
        raise ValueError("Choose a supported client DNS resolver.")
    return mode, custom_dns(custom) if mode == "custom" else ""


def auto_dns(server):
    values = server.get("auto_dns") or server.get("config", {}).get("dns") or []
    if isinstance(values, str):
        values = [values]
    found = []
    if isinstance(values, list):
        for item in values[:16]:
            if not isinstance(item, str):
                continue
            item = item.split("#", 1)[0].strip()
            try:
                if isinstance(ipaddress.ip_address(item), ipaddress.IPv4Address):
                    item = "tcp://" + item
            except ValueError:
                pass
            if len(item) > 256 or re.search(r"[\x00-\x20\x7f]", item):
                continue
            try:
                parsed = urlsplit(item)
                host, port = parsed.hostname, parsed.port
            except ValueError:
                continue
            if parsed.scheme not in ("https", "tls", "tcp") or not host or parsed.username or parsed.password or \
                    parsed.query or parsed.fragment or (port is not None and not 1 <= port <= 65535) or \
                    not re.fullmatch(r"[A-Za-z0-9.-]+", host) or \
                    any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
                        for label in host.split(".")) or \
                    (parsed.scheme == "https" and not parsed.path) or \
                    (parsed.scheme != "https" and parsed.path):
                continue
            if item not in found:
                found.append(item)
            if len(found) == 4:
                break
    return found or ["https://9.9.9.9/dns-query", "https://8.8.8.8/dns-query"]


def dns_nameservers(server):
    mode = server.get("dns_mode", "auto")
    servers = {
        "auto": auto_dns(server),
        "quad9": ["https://9.9.9.9/dns-query"],
        "google": ["https://8.8.8.8/dns-query"],
        "alibaba": ["https://223.5.5.5/dns-query"],
    }
    endpoints = [custom_dns(server.get("dns_custom", ""))] if mode == "custom" else servers.get(mode, servers["auto"])
    return [endpoint + "#blankvpn-upstream" for endpoint in endpoints]


def _ports():
    # Reserve distinct ports in both protocols until the entire tuple is chosen.
    held = []
    ports = []
    try:
        while len(ports) < 3:
            tcp = socket.socket()
            held.append(tcp)
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            if port == tor_client.SOCKS:
                continue
            udp = socket.socket(type=socket.SOCK_DGRAM)
            held.append(udp)
            try:
                udp.bind(("127.0.0.1", port))
            except OSError:
                continue
            ports.append(port)
    finally:
        for sock in held:
            sock.close()
    return ports


def configurations(server, ports):
    socks, dns, adapter = ports
    core = server["core"]
    if core not in ("mihomo", "xray", "sing-box"):
        raise ValueError("Unsupported proxy core.")
    target = copy.deepcopy(server["config"])
    native = None
    if core == "xray":
        target["tag"] = "selected"
        target.setdefault("streamSettings", {}).setdefault("sockopt", {})["domainStrategy"] = "UseIP"
        native = {"log": {"loglevel": "none"},
                  "dns": {"servers": ["https+local://1.1.1.1/dns-query", "https+local://9.9.9.9/dns-query"],
                          "queryStrategy": "UseIP"},
                  "inbounds": [{"listen": "127.0.0.1", "port": adapter, "protocol": "socks",
                                "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"}}],
                  "outbounds": [target]}
    if core == "sing-box":
        target["tag"] = "selected"
        native = {"log": {"disabled": True},
                  "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": adapter}],
                  "outbounds": [target],
                  "route": {"final": "selected", "default_domain_resolver": "bootstrap"},
                  "dns": {"servers": [{"type": "tls", "tag": "bootstrap", "server": "1.1.1.1",
                                       "tls": {"enabled": True, "server_name": "cloudflare-dns.com"}}],
                          "final": "bootstrap"}}
    if native is not None:
        target = {"type": "socks5", "server": "127.0.0.1", "port": adapter, "udp": True}
    target["name"] = "blankvpn-upstream"
    mihomo = {"allow-lan": False, "bind-address": "127.0.0.1", "socks-port": socks, "mode": "rule",
              "log-level": "silent", "ipv6": True, "geo-auto-update": False, "tun": {"enable": False},
              "profile": {"store-selected": False, "store-fake-ip": False},
              # Mihomo can skip a proxy for unsupported UDP. Reject the request
              # instead of allowing its implicit direct fallback.
              "proxies": [target], "rules": ["MATCH,blankvpn-upstream", "MATCH,REJECT"],
              "dns": {"enable": True, "listen": "127.0.0.1:%d" % dns, "ipv6": False,
                      "enhanced-mode": "redir-host", "default-nameserver": ["tls://1.1.1.1", "tls://9.9.9.9"],
                      "proxy-server-nameserver": ["tls://1.1.1.1", "tls://9.9.9.9"],
                      "nameserver": dns_nameservers(server)}}
    return native, mihomo


def _save(directory, name, value):
    path = directory / name
    tmp = path.with_suffix(".new")
    with open(tmp, "w", opener=lambda p, f: os.open(p, f, 0o600)) as fp:
        json.dump(value, fp)
    tmp.replace(path)
    return str(path)


def _identity(pid):
    try:
        fields = Path("/proc/%d/stat" % pid).read_text().rsplit(")", 1)[1].split()
        if fields[0] != "Z":
            return fields[19]  # starttime (field 22) distinguishes recycled process IDs
    except (OSError, IndexError, ValueError):
        pass
    return None


def _load(directory):
    try:
        return json.loads((directory / "state.json").read_text())
    except (OSError, ValueError):
        return {}


def _alive(row):
    return row.get("birth") is not None and _identity(row["pid"]) == row["birth"]


def _spawn(directory, state, argv):
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True, cwd=str(directory))
    row = {"pid": child.pid, "birth": _identity(child.pid), "name": Path(argv[0]).name}
    if row["birth"] is None:
        child.wait(timeout=2)
        raise ValueError("The %s core exited during startup." % row["name"])
    state["processes"].append(row)
    try:
        _save(directory, "state.json", state)
    except Exception:
        child.terminate()
        child.wait(timeout=3)
        raise
    return child


def _wait(check, child, label, timeout=7):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise ValueError("%s exited. Verify the core version and configuration." % label)
        if check():
            return
        time.sleep(0.1)
    raise ValueError("%s did not become ready." % label)


def _ownersock(proc, port, table):
    """Require the actual process to own its advertised loopback listener."""
    try:
        sockets = set()
        for line in Path("/proc/net/" + table).read_text().splitlines()[1:]:
            row = line.split()
            if row[1].upper() == "0100007F:%04X" % port and (table != "tcp" or row[3] == "0A"):
                sockets.add("socket:[%s]" % row[9])
        for fd in Path("/proc/%d/fd" % proc.pid).iterdir():
            try:
                if os.readlink(fd) in sockets:
                    return True
            except FileNotFoundError:
                continue
    except OSError:
        return False
    return False


def _launch(server, directory, device):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    socks, dns, adapter = _ports()
    state = {"hash": _fingerprint(server), "device": device, "socks_port": socks,
             "dns_port": dns, "started_at": time.time(), "processes": []}
    if server["core"] == "tor":
        state.update(socks_port=tor_client.SOCKS, control_port=adapter)
        argv = tor_client.command(_bin("tor"), directory, state, server)
        socks = state["socks_port"]
    else:
        native, mihomo = configurations(server, [socks, dns, adapter])
        if native is not None:
            path = _save(directory, "adapter.json", native)
            core = server["core"]
            child = _spawn(directory, state, [_bin(core), "run", "-c", path])
            _wait(lambda: _ownersock(child, adapter, "tcp"), child, core)
        path = _save(directory, "mihomo.json", mihomo)
        argv = [_bin("mihomo"), "-d", str(directory), "-f", path]
    child = _spawn(directory, state, argv)
    if server["core"] == "tor":
        # A responding cookie-authenticated control socket proves that our Tor
        # process has initialized and successfully bound all requested listeners.
        _wait(lambda: tor_client.details(state)["bootstrap"] is not None, child, "Tor client", timeout=20)
    else:
        _wait(lambda: _ownersock(child, socks, "tcp") and _ownersock(child, dns, "udp"), child, "Mihomo")
    if device:
        link = Path("/sys/class/net") / device
        if link.exists():
            raise ValueError("The reserved proxy tunnel name is already in use.")
        bridge = _spawn(directory, state, [_bin("tun2socks"), "--device", "tun://" + device,
                                          "--proxy", "socks5://127.0.0.1:%d" % socks,
                                          "--mtu", "1500", "--loglevel", "error"])
        _wait(link.exists, bridge, "tun2socks")
        # A /32 noprefixroute does not install a connected prefix in main.
        address = ip_address_for(server)
        subprocess.run(["ip", "-4", "address", "add", address + "/32", "dev", device, "noprefixroute"],
                       check=True, capture_output=True)
        subprocess.run(["ip", "link", "set", "dev", device, "up"], check=True, capture_output=True)
    return state


def ip_address_for(server):
    key = int(_key(server)[-4:], 16)
    return "198.19.%d.%d" % (key >> 8, key & 255)


def _clean(directory):
    rows = _load(directory).get("processes", [])
    for sig in (signal.SIGTERM, signal.SIGKILL):
        remaining = [row for row in reversed(rows) if _alive(row)]
        if not remaining:
            break
        for row in remaining:
            try:
                os.kill(row["pid"], sig)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and any(_alive(row) for row in remaining):
            time.sleep(0.05)
    if any(_alive(row) for row in rows):
        raise RuntimeError("A proxy core could not be stopped.")
    if directory.exists():
        shutil.rmtree(directory)


def stop(server):
    _clean(BASE / _key(server))


def status(server):
    dev = "bvp" + _key(server)
    state = _load(BASE / _key(server))
    ready = (state.get("hash") == _fingerprint(server) and state.get("device") == dev
             and bool(state.get("processes")) and all(_alive(p) for p in state["processes"])
             and (Path("/sys/class/net") / dev).exists())
    if ready and server.get("lan_socks"):
        ip, subnet = tor_client.lan()
        ready = (ip, subnet) == (state.get("lan_host"), state.get("lan_subnet"))
    return {"device": dev, "ready": ready, "dns_port": state.get("dns_port") if ready else None}


def start(server):
    current = status(server)
    if current["ready"]:
        return current
    directory = BASE / _key(server)
    _clean(directory)
    try:
        _launch(server, directory, current["device"])
    except Exception:
        _clean(directory)
        raise
    return status(server)


def _verified_https(port, timeout):
    for url, code in [("https://www.gstatic.com/generate_204", "204"),
                      ("https://example.com/", "200"),
                      ("https://www.baidu.com/", "200")]:
        started = time.monotonic()
        proc = subprocess.run(["curl", "-q", "--noproxy", "", "--proxy",
                               "socks5h://127.0.0.1:%s" % port, "--silent",
                               "--proto", "=https", "--max-time", str(timeout), "--output", "/dev/null",
                               "--write-out", "%{http_code}", url], text=True, capture_output=True)
        if proc.returncode == 0 and proc.stdout == code:
            return round((time.monotonic() - started) * 1000)
    return None


def _dns_ready(port):
    if not isinstance(port, int) or not 1024 <= port <= 65535:
        return False
    query_id = os.urandom(2)
    query = (query_id + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
             + b"\x07example\x03com\x00\x00\x01\x00\x01")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            client.sendto(query, ("127.0.0.1", port))
            answer, _ = client.recvfrom(512)
    except OSError:
        return False
    return (len(answer) >= 12 and answer[:2] == query_id and answer[2] & 0x80 != 0
            and answer[3] & 0x0f == 0 and int.from_bytes(answer[6:8], "big") > 0)


def test(server, require_active=False):
    directory = BASE / _key(server)
    temporary = None
    try:
        if status(server)["ready"]:
            state = _load(directory)
        elif require_active:
            return {"ok": True, "reachable": False,
                    "detail": "The assigned proxy tunnel is not running."}
        else:
            BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
            temporary = Path(tempfile.mkdtemp(prefix="probe-", dir=BASE))
            state = _launch(dict(server, lan_socks=False), temporary, None)
        started = time.monotonic()
        if server["core"] == "tor":
            proc = subprocess.run(["curl", "-q", "--noproxy", "", "--proxy",
                                   "socks5h://127.0.0.1:%s" % state["socks_port"], "--silent",
                                   "--fail", "--max-time", "45", "--max-filesize", "8192",
                                   "https://check.torproject.org/api/ip"], capture_output=True)
            try:
                reply = json.loads(proc.stdout)
                exit_ip = str(ipaddress.ip_address(reply["IP"]))
                if proc.returncode or reply.get("IsTor") is not True:
                    raise ValueError()
            except (KeyError, ValueError, TypeError):
                raise ValueError("The Tor Project could not confirm this exit. Check bootstrap progress.") from None
            return {"ok": True, "is_tor": True, "exit_ip": exit_ip,
                    "latency_ms": round((time.monotonic() - started) * 1000)}
        dns_ready = _dns_ready(state.get("dns_port"))
        # A newly started assigned listener can also precede its upstream DNS
        # and TLS path. Keep established exits to one test for fast failover.
        started_at = state.get("started_at")
        recent = temporary is not None or (isinstance(started_at, (int, float)) and
                                            0 <= time.time() - started_at <= 15)
        latency = _verified_https(state["socks_port"], 3 if recent else 20)
        if latency is None and recent:
            time.sleep(.25)
            latency = _verified_https(state["socks_port"], 20)
        if not dns_ready:
            detail = ("HTTPS passed, but the proxy client DNS failed. Choose a working Client DNS resolver."
                      if latency is not None else "Proxy client DNS and HTTPS both failed through this proxy.")
            return {"ok": True, "reachable": False, "detail": detail}
        if latency is not None:
            repeat = _verified_https(state["socks_port"], 8)
            if repeat is None:
                return {"ok": True, "reachable": None,
                        "detail": "Unstable: one HTTPS check passed, but the repeat failed."}
            return {"ok": True, "reachable": True, "latency_ms": latency}
        return {"ok": True, "reachable": False,
                "detail": "The exit did not complete a verified HTTPS request through its SOCKS listener."}
    finally:
        if temporary is not None:
            _clean(temporary)


def tor_status(server):
    current = _load(BASE / _key(server)) if server else {}
    return {**tor_client.details(current), "tailnet": tor_access.status(bool(server and server.get("enabled", True)))}
