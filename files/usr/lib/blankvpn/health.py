"""Verify the real egress of assigned group members independently of local process health."""
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import hashlib
import ipaddress
import json
import re
import signal
import subprocess
import time

import providers
import proxy_runtime
import state

INTERVAL = 30
MAX_AGE = 110


def records():
    return state.read(state.RUN / "group-health.json", {})


def signature(server):
    # A rotated account/profile needs a new successful probe.
    values = [server.get(k) for k in ("id", "type", "core", "private", "config", "device", "interface")]
    return hashlib.sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def eligible(server, row, now=None):
    now = time.time() if now is None else now
    return bool(row and row.get("ok") and row.get("profile") == signature(server)
                and 0 <= now - row["last_success"] <= MAX_AGE)


def observe(previous, server, success, now):
    profile = signature(server)
    last = previous if previous and previous["profile"] == profile else {}
    failures = 0 if success else last.get("failures", 0) + 1
    return {"profile": profile, "checked": now, "failures": failures,
            "last_success": now if success else last.get("last_success", 0),
            "ok": success or (failures < 2 and eligible(server, last, now))}


def _curl(options, url):
    try:
        result = subprocess.run(["curl", "-q", "--silent", "--fail", "--proto", "=https",
                                 "--max-time", "6", "--max-filesize", "16384", *options, url],
                                capture_output=True, timeout=8)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def check(server):
    try:
        if server["kind"] == "vpn":
            dev = providers.device(server)
            if not providers.status(server).get("ready"):
                return False
            with providers._probe_route(dev):
                data = _curl(["-4", "--noproxy", "*", "--interface", "if!" + dev, "--resolve",
                              "one.one.one.one:443:1.1.1.1"], "https://one.one.one.one/cdn-cgi/trace")
            matches = re.findall(rb"^ip=([^\s]+)$", data or b"", re.M)
            return len(matches) == 1 and ipaddress.IPv4Address(matches[0].decode()).is_global
        if not proxy_runtime.status(server)["ready"]:
            return False
        record = proxy_runtime._load(proxy_runtime.BASE / proxy_runtime._key(server))
        opts = ["--noproxy", "", "--proxy", "socks5h://127.0.0.1:%d" % record["socks_port"]]
        code = _curl([*opts, "--output", "/dev/null", "--write-out", "%{http_code}"],
                     "https://www.gstatic.com/generate_204")
        if code == b"204":
            return True
        data = _curl(opts, "https://1.1.1.1/cdn-cgi/trace")
        if re.search(rb"^ip=[0-9a-fA-F:.]+$", data or b"", re.M):
            return True
        data = _curl(opts, "https://223.5.5.5/resolve?name=example.com&type=A")
        reply = json.loads(data or b"{}")
        return isinstance(reply, dict) and reply.get("Status") == 0 and bool(reply.get("Answer"))
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError):
        return False


def _wanted():
    from supervisor import assignments
    cfg = state.load()
    if not cfg["enabled"]:
        return {}
    targets = assignments(cfg)
    members = {sid for g in cfg["groups"] if g.get("enabled", True) and g["id"] in targets
               for sid in g["servers"]}
    return {s["id"]: s for s in cfg["servers"] if s["id"] in members and s.get("enabled", True)}


def monitor():
    running = True

    def stop(*_):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    observations = records()
    pending = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        while running:
            try:
                servers = _wanted()
            except (OSError, ValueError, KeyError):
                time.sleep(2)
                continue
            changed = False
            for sid in list(observations):
                if sid not in servers or observations[sid]["profile"] != signature(servers[sid]):
                    del observations[sid]
                    changed = True
            for future, row in list(pending.items()):
                if not future.done():
                    continue
                del pending[future]
                sid = row["id"]
                if sid not in servers or signature(row) != signature(servers[sid]):
                    continue
                try:
                    success = future.result()
                except Exception:
                    success = False
                observations[sid] = observe(observations.get(sid), row, success, time.time())
                changed = True
            if changed:
                state.save(state.RUN / "group-health.json", observations)
            now = time.time()
            busy = {r["id"] for r in pending.values()}
            due = sorted(servers, key=lambda sid: observations.get(sid, {}).get("checked", 0))
            for sid in due:
                if len(pending) >= 4:
                    break
                row = observations.get(sid, {})
                # A first failed probe can simply precede TUN startup.
                delay = 4 if not row.get("last_success") else INTERVAL
                if sid not in busy and not 0 <= now - row.get("checked", 0) < delay:
                    pending[pool.submit(check, servers[sid])] = servers[sid]
            if pending:
                wait(list(pending), timeout=2, return_when=FIRST_COMPLETED)
            else:
                time.sleep(2)
