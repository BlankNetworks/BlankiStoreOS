"""Private durable settings, volatile state and serialized operations."""
import contextlib
import fcntl
import json
import os
import tempfile
from pathlib import Path

ETC = Path("/etc/blankvpn")
RUN = Path("/var/run/blankvpn")
VERSION = "0.2.0"
PUBLIC_STATUS = f"public-{VERSION}.json"

def defaults():
    base = {"coverage": "devices", "interfaces": ["lan"], "mode": "off",
            "server": "", "kill_switch": True, "enabled": False}
    return {"format": 1, "enabled": False, "network": base,
            "default_connection": {"mode": "off", "server": "", "kill_switch": False},
            "tailscale_network": dict(base, enabled=False, interfaces=["tailscale0"]),
            "servers": [], "devices": [], "groups": [], "lists": [], "subscriptions": [],
            "subscription_tunnel": {"enabled": False, "id": ""}}

def private(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path

def read(path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default

def save(path, value):
    private(path.parent)
    fd, temp = tempfile.mkstemp(prefix=".write-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(value, output, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp, path)
        directory = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)

def load():
    config = read(ETC / "config.json")
    if config is None:
        return defaults()
    if not isinstance(config, dict) or config.get("format") != 1:
        raise ValueError("Unsupported settings format. Existing settings have been preserved.")
    config = dict(defaults(), **config)
    # Preserve the selected exit and list references when the old YouTube preset
    # becomes a repository managed destination.
    import list_store
    from list_store import YOUTUBE_ID, NETFLIX_ID
    if not any(row.get("id") == YOUTUBE_ID for row in config.get("lists", [])):
        for row in config.get("lists", []):
            if row.get("builtin") or row.get("name", "").strip().lower() not in ("youtube", "youtube + (tv & music)"):
                continue
            prior = row["id"]
            server = row.get("server", "")
            enabled = row.get("enabled", True)
            row.clear()
            row.update(id=YOUTUBE_ID, name="Youtube + (TV & Music)", builtin="youtube",
                       enabled=enabled, server=server)
            for policy in [config["network"], config.get("default_connection", {}),
                           config["tailscale_network"], *config["devices"]]:
                policy["list_ids"] = [YOUTUBE_ID if item == prior else item for item in policy.get("list_ids", [])]
            break
    for kind, ident, names in (
            ('apple', list_store.APPLE_ID, ('apple',)),
            ('google', list_store.GOOGLE_ID, ('google', 'google services'))):
        if any(row.get('id') == ident for row in config.get('lists', [])):
            continue
        for row in config.get('lists', []):
            if row.get('builtin') or row.get('name', '').strip().lower() not in names:
                continue
            import extras
            prior = row['id']
            full = dict(list_store.content(row, ETC))
            base = extras.static_rules(kind)
            included = [entry for key in ('domains', 'cidrs') for entry in full.get(key, [])
                        if entry not in base[key]]
            if len(included) > list_store.MAX_MANAGED_EDITS:
                break  # Preserve an oversized custom list instead of discarding entries.
            row.clear()
            row.update(id=ident, name=kind.capitalize(), builtin=kind,
                       enabled=full.get('enabled', True), server=full.get('server', ''),
                       include=list_store.normalize_managed_edits(included), exclude=[])
            for policy in (config['network'], config.get('default_connection', {}),
                           config['tailscale_network'], *config['devices']):
                policy['list_ids'] = [ident if item == prior else item for item in policy.get('list_ids', [])]
            break
    for row in config.get("lists", []):
        if row.get("id") == NETFLIX_ID and row.get("builtin") == "netflix":
            # Keep the destination and device references while turning the
            # former managed snapshot into an ordinary editable list.
            import extras
            expanded = extras.expand_lists({"lists": [row]})["lists"][0]
            row.clear()
            row.update({key: value for key, value in expanded.items()
                        if key not in ("builtin", "include", "exclude")})
            break
    return config

@contextlib.contextmanager
def lock(name):
    with (private(RUN) / (name + ".lock")).open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield
