"""Pinned URnetwork Linux provider installer and persistent host controls."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

import state
import updater

RELEASE = "2026.12.8-1119934620"
SHA256 = {
    "aarch64": "c422ec78b9d7c7ac4e18a6020323d43181a3844cf8e3d3bcbffe325268425a92",
    "x86_64": "50867f46b03a316bc0a148111d9ef65f9a1cc0c2195f2f73e8ec37cf8d98a38f",
}
BIN = Path("/usr/libexec/blankvpn/urnetwork-provider")
HOME = state.ETC / "urnetwork-host"
SERVICE = "/etc/init.d/blankvpn-urnetwork"


def _run(*args, timeout=15, input_text=None):
    env = dict(os.environ, HOME=str(HOME))
    return subprocess.run(args, input=input_text, text=True, capture_output=True,
                          timeout=timeout, env=env)


def status():
    installed = BIN.is_file() and not BIN.is_symlink()
    reply = {"supported": os.uname().machine in SHA256,
             "installed": installed, "enabled": False, "signed_in": False,
             "running": False, "connected": False}
    if not reply["supported"]:
        reply["reason"] = "This architecture has no verified URnetwork provider binary yet."
        return reply
    enabled = _run(SERVICE, "enabled")
    reply["enabled"] = enabled.returncode == 0
    if installed:
        result = _run(str(BIN), "status", "--json")
        try:
            data = json.loads(result.stdout)
            reply.update({key: bool(data.get(key)) for key in ("signed_in", "running", "connected", "registered")})
            reply["version"] = str(data.get("version", ""))[:50]
        except (ValueError, TypeError):
            reply["reason"] = "The provider status could not be read."
    return reply


def install():
    machine = os.uname().machine
    if machine not in SHA256:
        raise ValueError("No verified URnetwork provider build is available for this router architecture.")
    if shutil.disk_usage("/overlay" if Path("/overlay").exists() else "/").free < 110 * 1024 * 1024:
        raise ValueError("Keep at least 110 MiB free before installing the URnetwork host binary.")
    asset = f"urnetwork-provider-{RELEASE}-linux-{'arm64' if machine == 'aarch64' else 'amd64'}.tar.gz"
    url = f"https://github.com/urnetwork/build/releases/download/v{RELEASE}/{asset}"
    BIN.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="blankvpn-urhost.", dir=str(BIN.parent)) as temp:
        archive = Path(temp) / asset
        digest = hashlib.sha256()
        with updater._open(url, 32 * 1024 * 1024) as stream, archive.open("wb") as output:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
                output.write(chunk)
                if output.tell() > 32 * 1024 * 1024:
                    raise ValueError("The URnetwork provider archive exceeds its size limit.")
        if digest.hexdigest() != SHA256[machine]:
            raise ValueError("The URnetwork provider archive failed SHA-256 verification.")
        with tarfile.open(archive, "r:gz") as package:
            members = [m for m in package.getmembers() if m.name == "urnetwork-provider" and m.isfile()]
            if len(members) != 1 or members[0].size > 80 * 1024 * 1024:
                raise ValueError("The URnetwork provider archive has an unexpected layout.")
            source = package.extractfile(members[0])
            if source is None:
                raise ValueError("The URnetwork provider binary is missing.")
            staged = Path(temp) / "provider"
            with staged.open("wb") as output:
                shutil.copyfileobj(source, output)
            staged.chmod(0o700)
            os.replace(staged, BIN)
    return status()


def login(code):
    if not BIN.is_file():
        raise ValueError("Install the verified URnetwork host binary first.")
    if not isinstance(code, str) or not 6 <= len(code.strip()) <= 1024 or re.search(r"[\x00-\x1f\x7f]", code):
        raise ValueError("Enter a current URnetwork host authorization code.")
    HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
    HOME.chmod(0o700)
    result = _run(str(BIN), "login", input_text=code.strip() + "\n", timeout=50)
    if result.returncode:
        raise ValueError("URnetwork host sign-in did not complete. Check the code and router connectivity.")
    reply = status()
    if not reply["signed_in"]:
        raise ValueError("URnetwork did not confirm this host sign-in.")
    return reply


def start():
    reply = status()
    if not reply["installed"] or not reply["signed_in"]:
        raise ValueError("Install the provider and sign in this host before enabling it.")
    HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
    for command in ("enable", "start"):
        result = _run(SERVICE, command, timeout=25)
        if result.returncode:
            raise ValueError("Could not " + command + " the URnetwork host service.")
    return status()


def stop():
    for command in ("disable", "stop"):
        result = _run(SERVICE, command, timeout=25)
        if result.returncode:
            raise ValueError("Could not " + command + " the URnetwork host service.")
    return status()


def action(name, args):
    if name == "urnetwork_host_status":
        return status()
    if name == "urnetwork_host_install":
        return install()
    if name == "urnetwork_host_login":
        return login(args.get("code", ""))
    if name == "urnetwork_host_start":
        return start()
    if name == "urnetwork_host_stop":
        return stop()
    raise ValueError("Unknown URnetwork host action.")
