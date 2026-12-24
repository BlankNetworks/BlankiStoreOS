"""Linux tunnel lifecycle and the adapter for Blank VPN's provider APIs."""
import base64
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
import uuid

import state
from vpn_address import ipv4_dns, set_address


LIB = Path(__file__).resolve().parent
RUN = Path("/var/run/blankvpn-vpn")
SYS = Path("/sys/class/net")
IFNAME = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}")
AUTH = {"mullvad", "ivpn", "mysterium", "pia", "nord", "azire"}


def _bridge(verb, args):
    php = shutil.which("php8-cli") or shutil.which("php-cli") or shutil.which("php")
    if not php:
        raise ValueError("Install the php8-cli dependency to use VPN provider management.")
    payload = json.dumps([verb, args])
    if len(payload.encode()) >= 524288:
        raise ValueError("VPN profile exceeds the import size limit.")
    process = subprocess.run(
        [php, "-d", "memory_limit=96M", "-d", "display_errors=0", str(LIB / "provider/bridge.php")],
        input=payload, capture_output=True, text=True, timeout=120)
    try:
        answer = json.loads(process.stdout)
    except ValueError:
        raise ValueError("VPN provider service failed. Verify the PHP CLI and extensions are installed.") from None
    if process.returncode or "error" in answer:
        raise ValueError(answer.get("error", "VPN provider request failed."))
    return answer["result"]


def _run(args, *, check=True, data=None, timeout=10):
    p = subprocess.run(args, input=data, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode:
        # wg, OpenVPN and curl diagnostics can include supplied credentials.
        raise ValueError("VPN operation failed in " + Path(args[0]).name + ".")
    return p


def _ifname(name):
    if not isinstance(name, str) or not IFNAME.fullmatch(name):
        raise ValueError("Select a WireGuard or OpenVPN tunnel interface.")
    return name


def device(server):
    if server["type"] == "attached":
        return _ifname(server["private"]["device"])
    return "bv" + hashlib.sha256(server["id"].encode()).hexdigest()[:12]


def _link(name):
    link = _run(["ip", "-j", "-d", "link", "show", "dev", name], check=False)
    rows = json.loads(link.stdout) if link.returncode == 0 else []
    return rows[0] if rows else {}


def _openvpn_tun(name):
    # Linux tun fdinfo identifies the process that actually holds this TUN.
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if os.readlink(proc / "exe").split("/")[-1] != "openvpn":
                continue
            for fd in (proc / "fdinfo").iterdir():
                try:
                    text = fd.read_text(errors="replace")
                except OSError:
                    continue
                if any(line.split() == ["iff:", name] for line in text.splitlines()):
                    return True
        except OSError:
            continue
    return False


def _native(name):
    link = _link(name)
    info = link.get("linkinfo", {})
    kind = info.get("info_kind")
    if kind == "wireguard":
        allowed = _run(["wg", "show", name, "allowed-ips"]).stdout.splitlines()
        if not any("0.0.0.0/0" in row.split()[1:] for row in allowed):
            raise ValueError("The attached WireGuard interface must include a default IPv4 peer.")
    elif kind != "tun" or info.get("info_data", {}).get("type") != "tun" or not _openvpn_tun(name):
        raise ValueError("Attach an existing WireGuard or OpenVPN TUN device.")
    return kind


def _name(value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 96 or any(ord(c) < 32 for c in value):
        raise ValueError("Enter a VPN server name of 1 to 96 characters.")
    return value.strip()


def action(settings, verb, args):
    if verb.startswith("urnetwork_"):
        if verb in ("urnetwork_import", "urnetwork_create"):
            import proxy_runtime
            dns_mode, dns_custom = proxy_runtime.dns_selection(args.get("dns_mode", "auto"), args.get("dns_custom", ""))
        if verb == "urnetwork_tunnel":
            # The API returns this complete, preshared WireGuard profile only
            # once. Parse and save it inside the same router action.
            info = _bridge(verb, args)
            private = _bridge("vpn_import", {"provider": "urnetwork", "type": "wireguard",
                                             "config": info["config"]})
            name = _name(info["name"])
            saved = {"id": uuid.uuid4().hex, "kind": "vpn", "type": "wireguard", "enabled": True,
                     "provider": "urnetwork", "name": name, "private": private,
                     "dns": ipv4_dns(private.get("dns"))}
            settings.setdefault("servers", []).append(saved)
            return {"id": saved["id"], "name": name}
        endpoint = _bridge(verb, args)
        if verb not in ("urnetwork_import", "urnetwork_create"):
            return endpoint
        import proxies
        parsed = proxies._parse(json.dumps({"name": endpoint["name"], "protocol": endpoint.get("protocol", "https"),
            "host": endpoint["host"], "port": endpoint["port"],
            "username": endpoint.get("username", "")}), manual=True)
        result = proxies._merge(settings, parsed, "manual", endpoint["name"])
        for server in settings["servers"]:
            if server["id"] in parsed["nodes"]:
                server["provider"] = "urnetwork"
                server["dns_mode"] = dns_mode
                if dns_mode == "custom":
                    server["dns_custom"] = dns_custom
        return result
    provider = args.get("provider", "other")
    servers = settings.setdefault("servers", [])
    if verb.startswith("provider_") and provider not in AUTH:
        if verb == "provider_status":
            return {"authenticated": False}
        raise ValueError("Import a provider-issued configuration for this VPN service.")
    if verb == "provider_logout" and provider == "ivpn" and any(
            s.get("provider") == provider and s.get("location") for s in servers):
        raise ValueError("Remove the account-provisioned IVPN tunnel before logging out.")
    if verb == "provider_add_many":
        ids = args.get("server_ids")
        if provider != "mullvad" or not isinstance(ids, list) or not 1 <= len(ids) <= 1024 or not all(
                isinstance(i, str) and re.fullmatch(r"[a-z0-9-]{1,63}", i) for i in ids):
            raise ValueError("Choose up to 1024 Mullvad servers from the catalog.")
        existing = {s.get("location") for s in servers if s.get("provider") == provider}
        requested = [i for i in dict.fromkeys(ids) if i not in existing]
        if requested:
            rows = _bridge(verb, {"provider": provider, "port": args.get("port", 51820),
                                  "country": args.get("country", ""), "server_ids": requested})["profiles"]
            additions = [{"id": uuid.uuid4().hex, "kind": "vpn", "type": "wireguard", "enabled": True,
                          "provider": provider, "name": _name(rows[i]["name"]), "location": i,
                          "dns": ipv4_dns(rows[i]["profile"]["dns"]), "private": rows[i]["profile"]} for i in requested]
            servers.extend(additions)
        return {"count": len(requested), "skipped": len(ids) - len(requested)}
    if verb not in ("provider_add", "vpn_import", "vpn_attach"):
        answer = _bridge(verb, args)
        if answer.get("approvalUrl"):
            answer["url"] = answer["approvalUrl"]
        return answer
    replace = None
    if args.get("id"):
        replace = next((s for s in servers if s["id"] == args["id"]), None)
        if not replace or replace.get("kind") != "vpn" or replace.get("provider") != provider:
            raise ValueError("Choose a saved tunnel for this VPN service.")
        if verb == "vpn_import":
            if replace.get("location") or replace["type"] != args.get("type", "wireguard"):
                raise ValueError("Choose an imported tunnel with the same protocol.")
        elif verb != "provider_add" or provider != "mullvad" or not replace.get("location"):
            raise ValueError("This tunnel cannot be replaced using this operation.")
    requested_name = _name(args["name"]) if args.get("name") else replace["name"] if replace else ""
    if verb == "provider_add":
        location = args.get("server_id")
        if not isinstance(location, str) or not location:
            raise ValueError("Select a VPN server first.")
        for saved in servers:
            if saved is replace or saved.get("provider") != provider or not saved.get("location"):
                continue
            if saved["location"] == location:
                raise ValueError("This provider location is already saved.")
            if provider == "ivpn":
                raise ValueError("Remove the existing IVPN account tunnel before switching locations.")
        provider_args = dict(args)
        provider_args.pop("expected_binding", None)
        if replace and replace["private"].get("accountBinding"):
            provider_args["expected_binding"] = replace["private"]["accountBinding"]
        info = _bridge(verb, provider_args)
        private = info["profile"]
        name = requested_name or _name(info["name"])
        kind = "wireguard"
    elif verb == "vpn_import":
        kind = args.get("type", "wireguard")
        private = _bridge(verb, {**args, "type": kind})
        name = requested_name or _name(provider + " " + kind)
    else:
        name = requested_name or "Existing VPN"
        native = _ifname(args.get("device"))
        if native.startswith("bv") or any(s.get("kind") == "vpn" and device(s) == native for s in servers):
            raise ValueError("This interface belongs to an existing Blank VPN tunnel.")
        _native(native)
        kind = "attached"
        private = {"device": native, "dns": args.get("dns", "")}
    dns = ipv4_dns(private.get("dns"))
    saved = {"id": replace["id"] if replace else uuid.uuid4().hex, "kind": "vpn", "type": kind,
             "enabled": replace.get("enabled", True) if replace else True, "provider": provider,
             "name": name, "private": private, "dns": dns}
    if verb == "provider_add":
        saved["location"] = location
    if replace:
        replace.update(saved)
    else:
        servers.append(saved)
    return {"id": saved["id"], "name": name}


def _key(value):
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        decoded = b""
    if len(decoded) != 32 or not any(decoded) or base64.b64encode(decoded).decode() != value:
        raise ValueError("Invalid WireGuard key.")
    return value


def _number(value, minimum, maximum):
    n = int(value)
    if not minimum <= n <= maximum:
        raise ValueError("WireGuard parameter is outside its allowed range.")
    return n


def _wg_config(conf):
    private = _key(conf["privateKey"])
    peer = _key(conf["publicKey"])
    host = conf["host"]
    try:
        ip = ipaddress.ip_address(host)
        host = f"[{ip}]" if ip.version == 6 else str(ip)
    except ValueError:
        if not isinstance(host, str) or len(host) > 253 or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", host):
            raise ValueError("Invalid WireGuard endpoint.")
    port = _number(conf["port"], 1, 65535)
    allowed = "0.0.0.0/0, ::/0" if conf.get("address6") else "0.0.0.0/0"
    lines = ["[Interface]", f"PrivateKey = {private}", "[Peer]", f"PublicKey = {peer}",
             f"Endpoint = {host}:{port}", f"AllowedIPs = {allowed}"]
    if conf.get("presharedKey"):
        lines.append("PresharedKey = " + _key(conf["presharedKey"]))
    keepalive = _number(conf.get("keepalive", 25), 0, 65535)
    # Initiate a first handshake before any LAN traffic can depend on this interface.
    lines.append(f"PersistentKeepalive = {keepalive or 25}")
    addresses = [ipaddress.ip_interface(conf["address"])]
    if addresses[0].version != 4:
        raise ValueError("An IPv4 WireGuard tunnel address is required.")
    if conf.get("address6"):
        v6 = ipaddress.IPv6Interface(conf["address6"])
        addresses.append(v6)
    return "\n".join(lines) + "\n", addresses, keepalive


def _owner(server):
    return "blankvpn:" + server["id"]


def _private_write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as fh:
        try:
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), 0o600)
            os.replace(fh.name, path)
        finally:
            if os.path.exists(fh.name):
                os.unlink(fh.name)


def _openvpn_files(server, directory):
    p = server["private"]
    # A restored config follows the same validation as a manual profile.
    p = _bridge("vpn_import", {"provider": server.get("provider", "other"), "type": "openvpn", "manual": p})
    dev = device(server)
    lines = ["client", "dev-type tun", f"dev {dev}", "proto " + ("tcp4-client" if p["proto"] == "tcp4" else "udp4"),
             "nobind", "resolv-retry infinite", "auth-nocache", "remote-cert-tls server", "disable-dco",
             # The sole local hook receives only a validated address and device. Never import hooks.
             "script-security 2", "ifconfig-noexec", f'up "{LIB / "openvpn-up"}"', "up-restart",
             "route-nopull", "route-noexec", 'pull-filter ignore "ifconfig-ipv6"', 'pull-filter ignore "block-outside-dns"',
             "verb 3", "keepalive %d %d" % (p["keepaliveInterval"], p["keepaliveTimeout"])]
    for remote in p["remoteList"].split(","):
        host, port = remote.rsplit(":", 1)
        lines.append(f"remote {host} {port}")
    for field in ("ca", "cert", "key"):
        if p.get(field):
            path = directory / field
            _private_write(path, p[field])
            lines.append(f"{field} {path}")
    if p.get("username"):
        path = directory / "auth"
        _private_write(path, p["username"] + "\n" + p["password"] + "\n")
        lines.append(f"auth-user-pass {path}")
    if p.get("tlsMode"):
        path = directory / "tls-key"
        _private_write(path, p["tlsKey"])
        suffix = " 1" if p["tlsMode"] == "auth" else ""
        lines.append(f"tls-{p['tlsMode']} {path}{suffix}")
    for field, option in (("verify","verify-x509-name"), ("auth","auth"), ("cipher","data-ciphers-fallback"),
                          ("dataCiphers","data-ciphers"), ("mtu","tun-mtu"), ("reneg","reneg-sec")):
        if p.get(field) not in (None, ""):
            lines.append(f"{option} {p[field]}")
    path = directory / "client.conf"
    _private_write(path, "\n".join(lines) + "\n")
    return path


def _pid(directory):
    try:
        pid = int((directory / "pid").read_text().strip())
        proc = Path("/proc") / str(pid)
        cmd = (proc / "cmdline").read_bytes().split(b"\0")
        return pid if pid > 1 and (proc / "exe").resolve().name == "openvpn" and os.fsencode(directory / "client.conf") in cmd else None
    except (OSError, ValueError):
        return None


def status(server):
    dev = device(server)
    result = {"device": dev, "dns": server.get("dns", ""), "ready": False}
    directory = RUN / dev
    if not (SYS / dev).exists():
        return result
    kind = server["type"]
    if kind != "attached":
        try:
            if (directory / "config.sha256").read_text() != _digest(server):
                return result
        except FileNotFoundError:
            return result
    link = _link(dev)
    if "UP" not in link.get("flags", []):
        return result
    if kind == "attached":
        try:
            kind = _native(dev)
        except ValueError:
            return result
    elif kind == "wireguard" and link.get("ifalias") != _owner(server):
        return result
    elif kind == "openvpn" and not _pid(directory):
        return result
    if kind == "wireguard":
        handshakes = _run(["wg", "show", dev, "latest-handshakes"], check=False)
        peers = {}
        for line in handshakes.stdout.splitlines():
            fields = line.split()
            if len(fields) == 2 and fields[1].isdigit():
                peers[fields[0]] = int(fields[1])
        if server["type"] == "attached":
            records = _run(["wg", "show", dev, "allowed-ips"]).stdout.splitlines()
            latest = max((peers.get(r.split()[0], 0) for r in records if "0.0.0.0/0" in r.split()[1:]), default=0)
        else:
            latest = peers.get(server["private"]["publicKey"], 0)
        result.update(last_handshake=latest, ready=latest > 0 and 0 <= time.time() - latest < 300)
    else:
        addr = _run(["ip", "-j", "-4", "addr", "show", "dev", dev])
        result["ready"] = any(row.get("addr_info") for row in json.loads(addr.stdout))
    return result


def _openvpn_stop(directory):
    pid = _pid(directory)
    if pid:
        os.kill(pid, signal.SIGTERM)
        for _ in range(40):
            if not _pid(directory):
                return
            time.sleep(.05)
        if _pid(directory) == pid:
            os.kill(pid, signal.SIGKILL)


def stop(server):
    kind = server["type"]
    if kind == "attached":
        return
    dev = device(server)
    directory = RUN / dev
    if kind == "openvpn":
        _openvpn_stop(directory)
    elif kind == "wireguard" and (SYS / dev).exists() and _link(dev).get("ifalias") == _owner(server):
        _run(["ip", "link", "del", "dev", dev])
    if directory.is_dir():
        shutil.rmtree(directory)


def _digest(server):
    return hashlib.sha256(json.dumps(server["private"], sort_keys=True).encode()).hexdigest()


def start(server):
    kind = server["type"]
    if kind == "attached":
        _native(device(server))
        return status(server)
    if kind not in ("wireguard", "openvpn"):
        raise ValueError("Unsupported VPN profile.")
    dev = device(server)
    conf = server["private"]
    directory = RUN / dev
    digest = _digest(server)
    stamp = directory / "config.sha256"
    if stamp.exists() and stamp.read_text() == digest:
        if (kind == "wireguard" and (SYS / dev).exists() and _link(dev).get("ifalias") == _owner(server)) or (
                kind == "openvpn" and _pid(directory)):
            record = status(server)
            if kind == "wireguard" and not int(conf.get("keepalive", 25)):
                # Preserve idle profiles after a confirmed handshake. If their
                # handshake expires, reinitiate it before policy can select them.
                priming = directory / "priming"
                if record["ready"] and priming.exists():
                    _run(["wg", "set", dev, "peer", conf["publicKey"], "persistent-keepalive", "0"])
                    priming.unlink()
                elif not record["ready"] and not priming.exists():
                    _run(["wg", "set", dev, "peer", conf["publicKey"], "persistent-keepalive", "25"])
                    priming.touch(mode=0o600)
            return record
    stop(server)
    if (SYS / dev).exists():
        raise ValueError("VPN device name is already in use.")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        if kind == "wireguard":
            config, addresses, keepalive = _wg_config(conf)
            _run(["ip", "link", "add", "dev", dev, "type", "wireguard"])
            try:
                _run(["ip", "link", "set", "dev", dev, "alias", _owner(server)])
            except Exception:
                _run(["ip", "link", "del", "dev", dev], check=False)
                raise
            _run(["wg", "setconf", dev, "/dev/stdin"], data=config)
            for address in addresses:
                set_address(dev, address.ip)
            mtu = _number(conf.get("mtu") or 1420, 1280, 9000)
            _run(["ip", "link", "set", "dev", dev, "mtu", str(mtu), "up"])
            if not keepalive:
                (directory / "priming").touch(mode=0o600)
        else:
            path = _openvpn_files(server, directory)
            process = subprocess.Popen(["openvpn", "--config", str(path), "--syslog", "blankvpn-" + dev],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, start_new_session=True)
            try:
                _private_write(directory / "pid", str(process.pid))
            except Exception:
                process.terminate()
                raise
            if process.poll() is not None:
                raise ValueError("The OpenVPN client exited during startup.")
        _private_write(stamp, digest)
    except Exception:
        stop(server)
        raise
    return status(server)

@contextlib.contextmanager
def _probe_route(dev):
    # A socket bound to this oif needs its own table even when no policy selects it.
    # Use exclusive add. An administrator's existing route must never be replaced.
    with state.lock("vpn-probe-" + _ifname(dev)):
        with _owned_probe_route(dev):
            yield


@contextlib.contextmanager
def _owned_probe_route(dev):
    table = str(0x68000000 + int(hashlib.sha256(dev.encode()).hexdigest()[:6], 16))
    route = ["1.1.1.1/32", "dev", dev, "table", table, "proto", "244"]
    rule = ["priority", "3998", "to", "1.1.1.1/32", "oif", dev, "lookup", table, "protocol", "244"]
    # Reclaim only an interrupted previous probe from this package.
    _run(["ip", "-4", "rule", "del", *rule], check=False)
    _run(["ip", "-4", "route", "del", *route], check=False)
    _run(["ip", "-4", "route", "add", *route])
    try:
        _run(["ip", "-4", "rule", "add", *rule])
        try:
            yield
        finally:
            _run(["ip", "-4", "rule", "del", *rule], check=False)
    finally:
        _run(["ip", "-4", "route", "del", *route], check=False)


def test(server):
    """Check a TLS endpoint over the tunnel, using a numeric bootstrap for its hostname."""
    dev = device(server)
    directory = RUN / dev
    previously_running = (server["type"] == "attached" or
                          server["type"] == "openvpn" and _pid(directory) or
                          server["type"] == "wireguard" and (SYS / dev).exists() and _link(dev).get("ifalias") == _owner(server))
    try:
        start(server)
        until = time.monotonic() + 15
        while not (SYS / dev).exists() and time.monotonic() < until:
            time.sleep(.25)
        if not (SYS / dev).exists():
            raise ValueError("The VPN did not bring up a tunnel interface.")
        with _probe_route(dev):
            command = ["curl", "-4", "--fail", "--silent", "--show-error", "--max-time", "12",
                       "--noproxy", "*", "--interface", "if!" + dev, "--resolve", "one.one.one.one:443:1.1.1.1",
                       "https://one.one.one.one/cdn-cgi/trace"]
            if not previously_running:
                # The interface may appear before its first handshake. Keep
                # both attempts inside the same protected probe route.
                warm = command.copy()
                warm[warm.index("--max-time") + 1] = "3"
                resp = _run(warm, check=False, timeout=6)
                if resp.returncode:
                    time.sleep(.25)
                    resp = _run(command, timeout=15)
            else:
                resp = _run(command, timeout=15)
        matches = re.findall(r"^ip=([^\s]+)$", resp.stdout, re.M)
        if len(matches) != 1 or not ipaddress.IPv4Address(matches[0]).is_global:
            raise ValueError("The VPN probe did not return a public IPv4 address.")
        return {"ok": True, "device": dev, "ip": matches[0], "message": "Verified VPN egress: " + matches[0]}
    finally:
        if not previously_running:
            stop(server)
