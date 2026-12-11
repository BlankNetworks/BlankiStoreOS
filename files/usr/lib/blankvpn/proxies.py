"""Proxy catalogue, subscription management and Linux exit dispatch."""
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

import proxy_runtime as runtime
import tor_client
import tor_access

MAX_BYTES = 4 * 1024 * 1024
ROOT = Path(__file__).parent
start = runtime.start
stop = runtime.stop
status = runtime.status


def _name(value, default):
    name = str(value or default).strip()
    if not name or len(name) > 80 or any(ord(c) < 32 for c in name):
        raise ValueError("Enter a single-line server or subscription name of up to 80 characters.")
    return name


def _parse(body, manual=False):
    if not isinstance(body, str) or len(body.encode()) > MAX_BYTES:
        raise ValueError("Proxy input must be text of up to 4 MiB.")
    php = shutil.which("php8-cli") or shutil.which("php-cli") or shutil.which("php")
    if not php:
        raise ValueError("Install php8-cli to import proxy profiles.")
    result = subprocess.run([php, "-d", "memory_limit=96M", str(ROOT / "proxy_import.php"), "manual" if manual else "import"],
                            input=body, text=True, capture_output=True, timeout=40)
    if result.returncode:
        message = result.stderr.strip()
        # Wrapping prevents PHP runtime notices or input data leaking into RPC logs.
        if len(message) > 220 or "\n" in message or "PHP " in message:
            message = "Proxy import failed. Check the input and required PHP modules."
        raise ValueError(message or "Proxy import failed.")
    return json.loads(result.stdout)


def _addresses(host, port):
    addresses = [item[4][0] for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    if not addresses or any(not ipaddress.ip_address(ip).is_global or
                            ipaddress.ip_address(ip).is_multicast for ip in addresses):
        raise ValueError("Subscriptions require a publicly routable HTTPS origin.")
    return list(dict.fromkeys(addresses))


def _usage(header):
    result = {}
    seen = set()
    for entry in header.split(";") if len(header) <= 1024 else ():
        match = re.fullmatch(r"\s*(upload|download|total|expire)\s*=\s*([0-9]{1,19})\s*", entry, re.I)
        if not match:
            continue
        key, value = match[1].lower(), int(match[2])
        if key in seen:
            result.pop(key, None)
            continue
        seen.add(key)
        if value <= (253402300799 if key == "expire" else 2**63 - 1):
            result[key] = value
    return result


def _download_feed(url):
    # Resolve and pin every hop, retaining the original host for TLS/SNI checks.
    for _ in range(4):
        if not isinstance(url, str) or len(url) > 8192 or re.search(r"[\x00-\x20\x7f]", url):
            raise ValueError("Enter a valid HTTPS subscription URL.")
        u = urlsplit(url)
        if u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None:
            raise ValueError("Subscriptions require an HTTPS URL without embedded login credentials.")
        port = u.port or 443
        addresses = _addresses(u.hostname, port)
        next_url = None
        for ip in addresses[:4]:
            connection = http.client.HTTPSConnection(u.hostname, port, timeout=10,
                                                     context=ssl.create_default_context())
            connection._create_connection = lambda _endpoint, timeout, source: socket.create_connection(
                (ip, port), timeout, source)
            try:
                path = urlunsplit(("", "", u.path or "/", u.query, ""))
                connection.request("GET", path, headers={"User-Agent": "clash.meta BlankVPN/1",
                                                        "Accept-Encoding": "identity"})
                response = connection.getresponse()
                if response.status in (301, 302, 303, 307, 308):
                    target = response.getheader("Location")
                    if not target:
                        raise ValueError("Subscription redirect is missing a destination.")
                    next_url = urljoin(url, target)
                    break
                if response.status != 200:
                    raise ValueError("Subscription server returned HTTP %d." % response.status)
                raw = response.read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES:
                    raise ValueError("Subscription exceeds 4 MiB.")
                return raw.decode("utf-8-sig"), _usage(response.getheader("Subscription-Userinfo", ""))
            except (OSError, http.client.HTTPException):
                continue
            finally:
                connection.close()
        if next_url is None:
            raise ValueError("Could not reach the subscription over a verified HTTPS connection.")
        url = next_url
    raise ValueError("Too many subscription redirects.")


def _feed(url):
    # Resolver calls and a peer trickling bytes can each outlast socket
    # timeouts. Keep the whole fetch under one wall-clock deadline and keep
    # the private URL off both the process list and error logs.
    try:
        result = subprocess.run([sys.executable, "-B", __file__, "--fetch-feed"], input=url,
                                capture_output=True, text=True, timeout=35)
    except subprocess.TimeoutExpired:
        raise ValueError("The subscription download exceeded 35 seconds.") from None
    if result.returncode:
        raise ValueError(result.stderr.strip() or "The HTTPS subscription download failed.")
    meta, body = result.stdout.split("\n", 1)
    return body, json.loads(meta)


REFRESH_PERIOD = 6 * 3600
RETRY_PERIOD = 1800


def _boot_time():
    try:
        for line in Path('/proc/stat').read_text().splitlines():
            if line.startswith('btime '):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0


def _refresh_due(row, last, now, boot):
    updated = int(row.get('updated') or 0)
    attempt = int(last.get('attempt') or 0)
    boot_due = boot > 0 and updated < boot
    periodic_due = bool(row.get('auto_refresh')) and now - updated >= REFRESH_PERIOD
    return (boot_due or periodic_due) and (attempt < boot or now - attempt >= RETRY_PERIOD)


def queue_due():
    """Restore routes first, then refresh each saved feed once after boot."""
    import state
    import transport
    import routing
    now = int(time.time())
    cfg = state.load()
    runtime = state.read(state.RUN / 'runtime.json', {})
    if runtime.get('revision') != cfg.get('revision') or 'enabled' not in runtime:
        return
    if cfg.get('enabled') and (not runtime.get('enabled') or not routing.intact()):
        return
    feeds = {r["id"]: r for r in cfg.get("subscriptions", [])}
    boot = _boot_time()
    path = state.RUN / "subscription-refresh.json"
    prior = state.read(path, {})
    attempts = {k: v for k, v in prior.items() if k in feeds}
    for sid, row in sorted(feeds.items(), key=lambda pair: pair[1]["updated"]):
        last = attempts.get(sid, {})
        token = last.get("job")
        if token and any(transport.path(token, ext).exists() for ext in ("queued", "running")):
            continue
        if not _refresh_due(row, last, now, boot):
            continue
        job = transport.new()
        state.save(transport.path(job, "queued"), {"name": "proxy_refresh_due", "args": {"id": sid}})
        attempts[sid] = {"attempt": now, "job": job}
        break
    if attempts != prior:
        state.save(path, attempts)


def _referenced(settings, ids):
    found = set()

    def visit(value):
        if isinstance(value, str) and value in ids:
            found.add(value)
        elif isinstance(value, dict):
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    for key, value in settings.items():
        if key not in ("servers", "subscriptions"):
            visit(value)
    return found


def _merge(settings, parsed, source, single_name=None):
    by_id = {s["id"]: s for s in settings.get("servers", [])}
    incoming = set(parsed["nodes"])
    pinned = _referenced(settings, set(by_id))
    if source != "manual":
        for sid, row in list(by_id.items()):
            origins = row.get("sources", [])
            if source not in origins or sid in incoming:
                continue
            row["sources"] = [s for s in origins if s != source]
            if not row["sources"]:
                if sid in pinned:
                    row["sources"] = ["manual"]
                else:
                    del by_id[sid]
    for sid, node in parsed["nodes"].items():
        if sid not in by_id:
            by_id[sid] = {k: node[k] for k in ("id", "name", "core", "protocol", "host", "port", "config")}
            by_id[sid].update(kind="proxy", type=node["protocol"], enabled=True, sources=[])
            if single_name and len(incoming) == 1:
                by_id[sid]["name"] = _name(single_name, node["name"])
        origins = by_id[sid].setdefault("sources", [])
        if source not in origins:
            origins.append(source)
    settings["servers"] = list(by_id.values())
    return {"count": len(incoming), "skipped": parsed["skipped"]}


def public_subscriptions(settings):
    return [{**{key: row[key] for key in ("id", "name", "count", "updated")},
             "auto_refresh": bool(row.get("auto_refresh")), "usage": row.get("usage", {})} for row in settings.get("subscriptions", [])]


def action(settings, verb, args):
    if verb == "proxy_cores":
        return {"cores": runtime.cores()}
    if verb == "proxy_test":
        server = next((s for s in settings.get("servers", []) if s["id"] == args.get("id")
                       and s.get("kind") in ("proxy", "tor")), None)
        if server is None:
            raise ValueError("Select a saved proxy or Tor exit.")
        from supervisor import assignments
        selected = assignments(settings)
        in_use = server["id"] in selected or any(
            group.get("id") in selected and server["id"] in group.get("servers", group.get("members", []))
            for group in settings.get("groups", []))
        return runtime.test(server, require_active=in_use)
    if verb in ("proxy_tor", "proxy_tor_status"):
        sid = hashlib.sha256(b"blankvpn:tor").hexdigest()
        rows = settings.setdefault("servers", [])
        row = next((s for s in rows if s["id"] == sid), None)
        if verb == "proxy_tor_status":
            return runtime.tor_status(row)
        name = _name(args.get("name"), "Tor")
        country = tor_client.country(args.get("country"))
        lan_access = args.get("lan_socks", False)
        enabled = args.get("enabled", row.get("enabled", True) if row else True)
        if type(lan_access) is not bool:
            raise ValueError("LAN SOCKS access must be on or off.")
        if type(enabled) is not bool:
            raise ValueError("Tor must be enabled or disabled.")
        if enabled:
            if not tor_client.lan()[0]:
                raise ValueError("Configure an active LAN IPv4 address before enabling Tor network access.")
            tor_access.preflight()
        elif row and any(rule.get("server") == sid for rule in
                         (settings.get("network", {}), settings.get("tailscale_network", {}),
                          *settings.get("devices", []), *settings.get("lists", []))):
            raise ValueError("Remove Tor from saved routing rules before disabling it.")
        elif not enabled:
            # Close an owned Tailscale path before saving the off state.
            tor_access.reconcile(False)
        if not row:
            row = dict(id=sid, kind="tor", type="tor", core="tor", protocol="tor")
            rows.append(row)
        # One switch owns both routed Tor and its LAN/Tailscale SOCKS paths.
        row.update(name=name, country=country, lan_socks=enabled, enabled=enabled)
        return {"id": sid, "count": 1}
    if verb in ("proxy_import", "proxy_manual"):
        is_manual = verb == "proxy_manual"
        parsed = _parse(json.dumps(args) if is_manual else args.get("text"), is_manual)
        return _merge(settings, parsed, "manual", args.get("name"))
    if verb not in ("proxy_subscribe", "proxy_refresh", "proxy_refresh_due", "proxy_subscription_auto", "proxy_remove_subscription"):
        raise ValueError("Unknown proxy operation.")
    feeds = settings.get("subscriptions", [])
    if "auto_refresh" in args and type(args["auto_refresh"]) is not bool:
        raise ValueError("Automatic refresh must be on or off.")
    if verb == "proxy_subscribe":
        url = str(args.get("url", "")).strip()
        sid = hashlib.sha256(url.encode()).hexdigest()
        row = {"id": sid, "url": url, "name": _name(args.get("name"), "Subscription"),
               "auto_refresh": args.get("auto_refresh", False)}
    else:
        sid = args.get("id")
        row = next((dict(f) for f in feeds if f["id"] == sid), None)
        if verb == "proxy_refresh_due" and (not row or not _refresh_due(
                row, {}, int(time.time()), _boot_time())):
            return {}
        if not row:
            raise ValueError("Select a saved subscription.")
    if verb == "proxy_subscription_auto":
        row["auto_refresh"] = args.get("auto_refresh", False)
        settings["subscriptions"] = [row if f["id"] == sid else f for f in feeds]
        return {"auto_refresh": row["auto_refresh"]}
    if verb == "proxy_remove_subscription":
        _merge(settings, {"nodes": {}, "skipped": 0}, sid)
        settings["subscriptions"] = [f for f in feeds if f["id"] != sid]
        return {"removed": True}
    body, usage = _feed(row["url"])
    parsed = _parse(body)
    result = _merge(settings, parsed, sid)
    row.update(count=result["count"], updated=int(time.time()), usage=usage)
    settings["subscriptions"] = [f for f in feeds if f["id"] != sid] + [row]
    return dict(result, id=sid)


if __name__ == "__main__":
    if sys.argv[1:] != ["--fetch-feed"]:
        sys.exit(2)
    try:
        body, usage = _download_feed(sys.stdin.read(8193))
        sys.stdout.write(json.dumps(usage) + "\n" + body)
    except (OSError, UnicodeError, http.client.HTTPException):
        sys.exit("The HTTPS subscription could not be resolved, reached or decoded.")
    except ValueError as exc:
        # Only bounded, product-authored messages are public. Errors raised by
        # urllib (e.g. a malformed port) may echo user input.
        msg = str(exc)
        if msg.startswith(("Subscription ", "Subscriptions ", "Enter a valid HTTPS", "Too many subscription ",
                           "Could not reach the subscription")) and len(msg) <= 140:
            sys.exit(msg)
        sys.exit("The subscription URL or response is invalid.")
