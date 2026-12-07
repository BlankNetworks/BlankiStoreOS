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
            "servers": [], "devices": [], "groups": [], "lists": [], "subscriptions": []}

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
    return dict(defaults(), **config)

@contextlib.contextmanager
def lock(name):
    with (private(RUN) / (name + ".lock")).open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield
