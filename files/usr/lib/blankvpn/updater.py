"""Explicit, same-repository package updates for opkg and apk installations."""
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request

import state


APP = "luci-app-blankvpn"
CORES = "blankvpn-cores"
REPO = "BlankNetworks/BlankiStoreOS"
API = "https://api.github.com/repos/" + REPO + "/releases/latest"
BASE = "https://github.com/" + REPO + "/releases/download/"
ROOT = Path("/var/run/blankvpn-update")
ARCHES = ("x86_64", "aarch64_cortex-a72", "aarch64_cortex-a53", "aarch64_generic")
TAG = re.compile(r"([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})-(?:r)?([0-9]{1,6})")
HEX = re.compile(r"[0-9a-f]{64}")
LIMIT = 512 * 1024 * 1024


def _version(text):
    m = TAG.fullmatch(text)
    if not m:
        raise ValueError("Unrecognized Blank VPN package version.")
    return tuple(int(n) for n in m.groups())


def _run(args, timeout=20):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def _platform():
    fields = dict(line.split("=", 1) for line in Path("/etc/openwrt_release").read_text().splitlines()
                  if "=" in line and not line.lstrip().startswith("#"))
    release = fields.get("DISTRIB_RELEASE", "").strip().strip("\"'")
    series = next((s for s in ("24.10", "25.12") if release == s or release.startswith(s + ".")), "")
    if series == "24.10":
        p = _run(["opkg", "print-architecture"])
        archs = [r.split()[1] for r in p.stdout.splitlines() if len(r.split()) == 3 and r.split()[0] == "arch"]
        manager = "opkg"
    elif series == "25.12":
        p = _run(["apk", "--print-arch"])
        distro_arch = fields.get("DISTRIB_ARCH","").strip().strip("\"'")
        archs = [distro_arch] if distro_arch else (
            Path("/etc/apk/arch").read_text().split() if Path("/etc/apk/arch").is_file() else p.stdout.split())
        manager = "apk"
    else:
        raise ValueError("No Blank VPN upgrade is available for this firmware series.")
    arch = next((a for a in ARCHES if a in archs), "")
    if p.returncode or not arch:
        raise ValueError("No Blank VPN upgrade matches this package architecture.")
    return series, arch, manager


def _installed(manager, name):
    if manager == "apk":
        p = _run(["apk", "list", "--installed", "--manifest", name])
        if p.returncode:
            raise ValueError("Cannot read the installed APK package database.")
        rows = [r.split()[1] for r in p.stdout.splitlines() if len(r.split()) == 2 and r.split()[0] == name]
    else:
        p = _run(["opkg", "status", name])
        if p.returncode:
            raise ValueError("Cannot read the installed opkg package database.")
        rows = []
        for section in p.stdout.strip().split("\n\n"):
            fields = dict(line.split(": ", 1) for line in section.splitlines() if ": " in line)
            if fields.get("Package") != name:
                continue
            if fields.get("Status", "").split()[-1:] != ["installed"]:
                raise ValueError("The existing package transaction is incomplete. Check the router package manager.")
            rows.append(fields.get("Version", ""))
    if len(rows) > 1:
        raise ValueError("The package manager returned multiple installed versions.")
    if rows:
        _version(rows[0])
    return rows[0] if rows else ""


class _GitHubRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, url):
        dest = urlsplit(url)
        if (dest.scheme != "https" or dest.username or dest.password or dest.port not in (None, 443)
                or dest.hostname not in {"github.com", "release-assets.githubusercontent.com",
                                         "objects.githubusercontent.com", "github-releases.githubusercontent.com"}):
            raise ValueError("GitHub redirected the release to an unexpected host.")
        return super().redirect_request(req, fp, code, msg, headers, url)


def _open(url):
    req = Request(url, headers={"User-Agent": "BlankVPN-iStoreOS-update", "Accept": "application/json" if url == API else "*/*"})
    return build_opener(ProxyHandler({}), _GitHubRedirect()).open(req, timeout=30)


def _small(url, limit):
    with _open(url) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("The release metadata exceeds its size limit.")
    return data


def _latest():
    try:
        release = json.loads(_small(API, 2 * 1024 * 1024))
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise ValueError(f"GitHub release lookup returned HTTP {exc.code}.") from exc
    except (OSError, URLError) as exc:
        raise ValueError("Could not connect to GitHub to check for updates.") from exc
    tag = release.get("tag_name", "")
    if release.get("draft") or release.get("prerelease") or not tag.startswith("v") or "-r" in tag:
        raise ValueError("The repository returned an unsupported release tag.")
    version = tag[1:]
    _version(version)
    assets = {}
    for asset in release.get("assets", []):
        name = asset.get("name")
        if not isinstance(name, str) or asset.get("browser_download_url") != BASE + tag + "/" + name:
            raise ValueError("The release asset is outside the BlankiStoreOS repository.")
        if name in assets:
            raise ValueError("Duplicate release asset.")
        assets[name] = asset
    if "SHA256SUMS" not in assets:
        raise ValueError("The release is missing its checksum manifest.")
    return version, assets


def _filename(name, version, manager, arch):
    a = arch if name == CORES else ("all" if manager == "opkg" else "noarch")
    if manager == "opkg":
        return f"{name}_{version}_{a}.ipk"
    release, rev = version.rsplit("-", 1)
    return f"{name}-{release}-r{rev}.{a}.apk"


def _plan():
    series, arch, manager = _platform()
    current = {p: _installed(manager, p) for p in (CORES, APP)}
    if not current[APP]:
        raise ValueError("The Blank VPN application is missing from the package database.")
    public = dict(installed=current[APP], cores_installed=current[CORES], arch=arch, series=series,
                  available=False, version="", manager=manager)
    latest = _latest()
    if latest is None:
        return dict(public, message="No published BlankiStoreOS release is available."), []
    version, assets = latest
    public["version"] = version
    target = _version(version)
    if any(v and _version(v) > target for v in current.values()):
        return dict(public, message="An installed package is newer than the published release."), []
    wanted = []
    for package, have in current.items():
        if have and _version(have) == target:
            continue
        filename = _filename(package, version, manager, arch)
        asset = assets.get(filename)
        if not asset or type(asset.get("size")) is not int or not 0 < asset["size"] <= LIMIT:
            raise ValueError("The release has no compatible " + package + " asset for this router.")
        wanted.append((package, filename, asset))
    return dict(public, available=bool(wanted), message="Package update available." if wanted else "The application and cores are up to date."), wanted


def _write(stage, message, **extras):
    result = dict(stage=stage, message=message, updated=int(time.time()), **extras)
    state.save(ROOT / "status.json", result)
    return result


def status():
    result = state.read(ROOT / "status.json", {"stage": "idle", "message": "Updates are checked on request."})
    if result["stage"] in ("installing", "downloading", "queued") and time.time() - result["updated"] > 45 and not _busy():
        return {**result, "stage": "failed", "message": "The update process was interrupted. Check the installed versions."}
    return result


def _busy():
    if not (ROOT / "job.lock").is_file():
        return False
    with (ROOT / "job.lock").open() as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False


def _space(path, needed):
    if shutil.disk_usage(path).free < needed:
        raise ValueError("Insufficient free space on " + str(path) + f" (need {((needed + 1048575)//1048576)} MiB).")


def _checksums(version, names):
    data = _small(BASE + "v" + version + "/SHA256SUMS", 128 * 1024).decode("ascii")
    found = {}
    for row in data.splitlines():
        cols = row.split()
        if len(cols) != 2 or cols[1] not in names:
            continue
        key, filename = cols
        if filename in found or not HEX.fullmatch(key):
            raise ValueError("Invalid release checksum manifest.")
        found[filename] = key
    if set(found) != set(names):
        raise ValueError("Missing package checksum in the published manifest.")
    return found


def _download(asset, destination, expected):
    digest = asset.get("digest")
    if digest and digest != "sha256:" + expected:
        raise ValueError("GitHub asset digest and published manifest disagree.")
    sha = hashlib.sha256()
    total = 0
    with _open(asset["browser_download_url"]) as response, destination.open("xb") as out:
        while block := response.read(256 * 1024):
            total += len(block)
            if total > asset["size"]:
                raise ValueError("The release download exceeded its declared size.")
            sha.update(block)
            out.write(block)
    if total != asset["size"] or sha.hexdigest() != expected:
        raise ValueError("Downloaded package failed size or SHA256 verification.")


def _metadata(path, manager):
    if manager == "opkg":
        with tarfile.open(path, "r|gz") as outer:
            for m in outer:
                if m.name.lstrip("./") == "control.tar.gz" and m.isfile() and 0 < m.size < 262144:
                    data = outer.extractfile(m).read()
                    break
            else:
                raise ValueError("Invalid IPK control archive.")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as inner:
            for m in inner:
                if m.name.lstrip("./") == "control" and m.isfile() and m.size <= 65536:
                    lines = inner.extractfile(m).read().decode().splitlines()
                    fields = dict(r.split(": ", 1) for r in lines if ": " in r)
                    return fields["Package"], fields["Version"], fields["Architecture"], int(fields["Installed-Size"])
        raise ValueError("IPK package metadata unavailable.")
    p = _run(["apk", "adbdump", "--format", "json", str(path)])
    if p.returncode:
        raise ValueError("APK package metadata unavailable.")
    def metadata(obj):
        if isinstance(obj, dict):
            if all(k in obj for k in ("name", "version", "arch", "installed-size")):
                return obj
            nodes = obj.values()
        else:
            nodes = obj if isinstance(obj, list) else ()
        return next((v for x in nodes if (v := metadata(x))), None)
    info = metadata(json.loads(p.stdout))
    if not info:
        raise ValueError("Invalid APK package metadata.")
    return info["name"], info["version"], info["arch"], int(info["installed-size"])


def _upgrade(version):
    plan, wanted = _plan()
    if version != plan["version"] or not plan["available"]:
        raise ValueError("The update selection changed. Check for updates again.")
    manager = plan["manager"]
    checks = _checksums(version, [r[1] for r in wanted])
    _write("downloading", "Verifying the release packages.", version=version)
    staging = Path("/tmp")
    disk = Path("/overlay") if Path("/overlay").is_mount() else Path("/")
    _space(staging, 8 * 1024 * 1024 + sum(asset["size"] for _, _, asset in wanted))
    with tempfile.TemporaryDirectory(prefix="blankvpn-update.", dir=staging) as tmp:
        files = []
        needed = 8 * 1024 * 1024
        for package, filename, asset in wanted:
            path = Path(tmp) / filename
            _download(asset, path, checks[filename])
            name, v, arch, size = _metadata(path, manager)
            if (name != package or _version(v) != _version(version) or
                    arch != (plan["arch"] if name == CORES else "all" if manager == "opkg" else "noarch") or
                    not 0 < size < 4 * LIMIT):
                raise ValueError("Downloaded package metadata does not match the selected release.")
            needed += size
            files.append(str(path))
        _space(disk, needed)
        current = [_installed(manager, p) for p, _, _ in wanted]
        if any(v and _version(v) >= _version(version) for v in current):
            raise ValueError("An installed version changed while downloading. Check for updates again.")
        if manager == "opkg":
            apply = ["opkg", "install", *files]
            preview = ["opkg", "--noaction", "install", *files]
        else:
            apply = ["apk", "add", "--allow-untrusted", *files]
            preview = ["apk", "add", "--simulate", "--allow-untrusted", *files]
        if _run(preview, 120).returncode:
            if _run([manager, "update"], 180).returncode or _run(preview, 120).returncode:
                raise ValueError("The package manager could not resolve this upgrade from the configured feeds.")
        _write("installing", "Installing verified packages. The dashboard may briefly reconnect.", version=version)
        # Do not terminate a running transaction with an arbitrary update timeout.
        proc = subprocess.run(apply, stdin=subprocess.DEVNULL)
        if proc.returncode or any(_version(_installed(manager, p)) != _version(version) for p in (APP, CORES)):
            raise ValueError("The package manager did not confirm a complete update. Check the router system log.")
    return _write("complete", "Application and proxy core package versions verified.", version=version)


def action(cfg, verb, args):
    if verb == "update_status":
        return status()
    if verb not in ("update_install", "update_check"):
        raise ValueError("Unknown update operation.")
    current = status()
    if current["stage"] in ("queued", "downloading", "installing") or _busy():
        if verb == "update_check":
            return current
        raise ValueError("Another update is running.")
    plan, _ = _plan()
    if verb == "update_check":
        return _write("checked", **plan)
    if args.get("version") != plan["version"] or not plan["available"]:
        raise ValueError("Select an available newer release.")
    state.save(ROOT / "request.json", {"version": plan["version"]})
    answer = _write("queued", "Starting the package updater.", version=plan["version"])
    try:
        result = _run(["/etc/init.d/blankvpn-update", "start"])
        if result.returncode:
            raise ValueError("Could not start the package updater.")
    except Exception:
        _write("failed", "Could not start the package updater.")
        raise
    return answer


def worker():
    with (state.private(ROOT) / "job.lock").open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        intent = state.read(ROOT / "request.json")
        if not intent:
            return
        (ROOT / "request.json").unlink()
        version = intent.get("version", "")
        try:
            _version(version)
            _upgrade(version)
        except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
            message = str(error) if isinstance(error, ValueError) else "Check network access, package manager state, and storage."
            _write("failed", message[:320], version=version)


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["run"]:
        worker()
