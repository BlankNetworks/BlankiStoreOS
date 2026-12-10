"""Explicit, same-repository package updates for opkg and apk installations."""
import fcntl
import hashlib
import io
import json
import os
from contextlib import contextmanager
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request

import state


APP = "luci-app-blankvpn"
CORES = "blankvpn-cores"
REPO = "BlankNetworks/BlankiStoreOS"
API = "https://api.github.com/repos/" + REPO + "/releases/latest"
BASE = "https://github.com/" + REPO + "/releases/download/"
ROOT = Path("/var/run/blankvpn-update")
ARCHES = ("x86_64", "aarch64_cortex-a76", "aarch64_cortex-a72", "aarch64_cortex-a53", "aarch64_generic")
TAG = re.compile(r"([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})-(?:r)?([0-9]{1,6})")
HEX = re.compile(r"[0-9a-f]{64}")
LIMIT = 512 * 1024 * 1024
DOH = "https://1.1.1.1/dns-query"
RELEASE_HOSTS = {"github.com", "api.github.com", "release-assets.githubusercontent.com",
                 "objects.githubusercontent.com", "github-releases.githubusercontent.com"}
TOR_NAMES = ("tor", "tor-basic", "tor-geoip")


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
        # opkg can still hold its database lock just after the package's
        # first-boot install. Retry the read before declaring the ABI invalid.
        for attempt in range(20):
            p = _run(["opkg", "print-architecture"])
            if p.returncode == 0:
                break
            if attempt < 19:
                time.sleep(.25)
        archs = [r.split()[1] for r in p.stdout.splitlines() if len(r.split()) == 3 and r.split()[0] == "arch"]
        distro_arch = fields.get("DISTRIB_ARCH", "").strip().strip("\"'")
        if distro_arch and distro_arch not in archs:
            archs.append(distro_arch)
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
        # On first boot the package post-install hook and opkg's status writer
        # can overlap a dashboard update check. Retry the read briefly; do not
        # infer an installed package from files on disk.
        for attempt in range(5):
            p = _run(["opkg", "status", name])
            if p.returncode == 0:
                break
            if attempt < 4:
                time.sleep(.25)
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
        _release_url(url)
        return super().redirect_request(req, fp, code, msg, headers, url)


def _release_url(url):
    dest = urlsplit(url)
    if (dest.scheme != "https" or dest.username or dest.password or dest.port not in (None, 443)
            or dest.hostname not in RELEASE_HOSTS):
        raise ValueError("GitHub redirected the release to an unexpected host.")
    return url


@contextmanager
def _doh_open(url, maximum):
    """Use pinned HTTPS DNS when the router's ordinary resolver is unavailable."""
    _release_url(url)
    temporary_root = Path("/tmp")
    if shutil.disk_usage(temporary_root).free < maximum + 8 * 1024 * 1024:
        temporary_root = Path("/overlay") if Path("/overlay").is_mount() else Path("/")
        _space(temporary_root, maximum + 8 * 1024 * 1024)
    with tempfile.TemporaryDirectory(prefix="blankvpn-doh.", dir=temporary_root) as tmp:
        body, headers = Path(tmp) / "body", Path(tmp) / "headers"
        for _ in range(5):
            command = ["curl", "-q", "--silent", "--show-error", "--noproxy", "*",
                       "--proto", "=https", "--doh-url", DOH, "--connect-timeout", "8",
                       "--max-time", "300", "--max-filesize", str(maximum),
                       "--max-redirs", "0", "--dump-header", str(headers),
                       "--output", str(body), "--write-out", "%{http_code}", url]
            for attempt in range(3):
                try:
                    result = subprocess.run(command, capture_output=True, text=True, timeout=310)
                except OSError as exc:
                    raise ValueError("Could not start the HTTPS DNS release downloader.") from exc
                except subprocess.TimeoutExpired:
                    result = None
                if result is not None and result.returncode == 0:
                    break
                if attempt < 2:
                    time.sleep(attempt + 1)
            else:
                code = "timeout" if result is None else str(result.returncode)
                raise ValueError("Could not download the release using HTTPS DNS fallback (curl " + code + ").")
            status = result.stdout.strip()
            if status == "200":
                with body.open("rb") as response:
                    yield response
                return
            if status == "404":
                raise HTTPError(url, 404, "Release not found", None, None)
            if status not in {"301", "302", "303", "307", "308"}:
                raise ValueError("GitHub release download returned HTTP " + status + ".")
            locations = [line.split(":", 1)[1].strip() for line in headers.read_text().splitlines()
                         if line.lower().startswith("location:")]
            if len(locations) != 1:
                raise ValueError("GitHub release redirect is missing or ambiguous.")
            url = _release_url(urljoin(url, locations[0]))
        raise ValueError("GitHub release redirected too many times.")


@contextmanager
def _open(url, maximum=LIMIT):
    _release_url(url)
    req = Request(url, headers={"User-Agent": "BlankVPN-iStoreOS-update", "Accept": "application/json" if url == API else "*/*"})
    try:
        response = build_opener(ProxyHandler({}), _GitHubRedirect()).open(req, timeout=8)
    except (OSError, URLError):
        with _doh_open(url, maximum) as response:
            yield response
    else:
        with response:
            yield response


def _small(url, limit):
    with _open(url, limit + 1) as response:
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


def tor_status():
    result = state.read(ROOT / "tor-status.json", {"stage": "idle", "message": "Tor packages are checked on request."})
    if result["stage"] in ("queued", "checking", "installing") and time.time() - result["updated"] > 45 and not _busy():
        return {**result, "stage": "failed", "message": "The Tor update process was interrupted. Check the installed packages."}
    if not result.get("installed"):
        try:
            installed, packages = _tor_inventory(_platform()[2])
            result = {**result, "installed": {name: installed[name] for name in packages}}
        except (ValueError, OSError, subprocess.SubprocessError):
            pass
    return result


def _tor_write(stage, message, **extras):
    result = dict(stage=stage, message=message, updated=int(time.time()), **extras)
    state.save(ROOT / "tor-status.json", result)
    return result


def _native_installed(manager, name):
    if manager == "apk":
        result = _run(["apk", "list", "--installed", "--manifest", name])
        if result.returncode:
            raise ValueError("Cannot read installed Tor packages from apk.")
        versions = [row.split()[1] for row in result.stdout.splitlines()
                    if len(row.split()) == 2 and row.split()[0] == name]
    else:
        result = _run(["opkg", "status", name])
        if result.returncode:
            raise ValueError("Cannot read installed Tor packages from opkg.")
        versions = []
        for section in result.stdout.strip().split("\n\n"):
            fields = dict(line.split(": ", 1) for line in section.splitlines() if ": " in line)
            if fields.get("Package") == name and fields.get("Status", "").split()[-1:] == ["installed"]:
                versions.append(fields.get("Version", ""))
    if len(versions) > 1:
        raise ValueError("The package manager returned multiple Tor versions.")
    return versions[0] if versions else ""


def _tor_inventory(manager):
    installed = {name: _native_installed(manager, name) for name in TOR_NAMES}
    if not (installed["tor"] or installed["tor-basic"]):
        raise ValueError("Install the native Tor package from the iStoreOS feeds before checking its updates.")
    if installed["tor"] and installed["tor-basic"]:
        raise ValueError("Both Tor package variants appear installed. Review the package database.")
    packages = ["tor" if installed["tor"] else "tor-basic"]
    if installed["tor-geoip"]:
        packages.append("tor-geoip")
    return installed, packages


def _tor_plan():
    _, _, manager = _platform()
    installed, packages = _tor_inventory(manager)
    try:
        refreshed = _run([manager, "update"], 180)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("Could not reach the configured iStoreOS package feeds. Check router DNS and HTTPS access.") from exc
    if refreshed.returncode:
        raise ValueError("Could not refresh the configured iStoreOS package feeds. Check router DNS, HTTPS access and feed availability.")
    if manager == "apk":
        preview = _run(["apk", "upgrade", "--simulate", "--no-network", *packages], 120)
        if preview.returncode:
            raise ValueError("The iStoreOS feeds could not resolve a safe Tor upgrade.")
        operations = re.findall(r"(?m)^\(\d+/\d+\)\s+(Installing|Upgrading|Downgrading|Removing|Purging)\s+(\S+)",
                                preview.stdout + "\n" + preview.stderr)
        if any(operation != "Upgrading" or name not in packages for operation, name in operations):
            raise ValueError("The Tor upgrade plan includes other packages. Update them separately before continuing.")
        actions = [name for _, name in operations]
        changed = [name for name in packages if name in actions]
    else:
        preview = _run(["opkg", "list-upgradable"], 30)
        if preview.returncode:
            raise ValueError("Could not inspect Tor upgrades in the configured iStoreOS feeds.")
        available = {row.split(" - ", 1)[0] for row in preview.stdout.splitlines() if " - " in row}
        changed = [name for name in packages if name in available]
        if changed:
            preview = _run(["opkg", "--noaction", "upgrade", *changed], 120)
            if preview.returncode:
                raise ValueError("The iStoreOS feeds could not resolve a safe Tor upgrade.")
            operations = re.findall(r"(?m)^(Installing|Upgrading|Downgrading|Removing)\s+(\S+)",
                                    preview.stdout + "\n" + preview.stderr)
            if any(operation != "Upgrading" or name not in changed for operation, name in operations):
                raise ValueError("The Tor upgrade plan includes other packages. Update them separately before continuing.")
    return {"installed": {name: installed[name] for name in packages}, "packages": changed,
            "available": bool(changed), "manager": manager,
            "message": "Native Tor update available from the configured iStoreOS feeds." if changed
                       else "Native Tor packages are up to date in the configured iStoreOS feeds."}


def _tor_upgrade():
    checked = tor_status()
    _tor_write("checking", "Refreshing the configured iStoreOS package feeds.")
    plan = _tor_plan()
    if (plan["packages"] != checked.get("packages") or plan["installed"] != checked.get("installed")):
        raise ValueError("The Tor package plan changed. Check for updates again.")
    if not plan["available"]:
        return _tor_write("complete", plan["message"], **{k: v for k, v in plan.items() if k != "message"})
    manager, packages = plan["manager"], plan["packages"]
    prior = plan["installed"]
    _tor_write("installing", "Upgrading native Tor packages from the configured iStoreOS feeds.",
               **{k: v for k, v in plan.items() if k != "message"})
    command = [manager, "upgrade", *packages]
    if subprocess.run(command, stdin=subprocess.DEVNULL).returncode:
        raise ValueError("The package manager could not complete the Tor upgrade. Check the router system log.")
    installed, _ = _tor_inventory(manager)
    if any(installed[name] == prior[name] for name in packages):
        raise ValueError("The package manager did not confirm every Tor package update.")
    # The client supervisor notices the changed Tor executable fingerprint.
    # A public relay runs under a separate service and needs its own restart.
    if state.load().get("relay", {}).get("enabled"):
        if _run(["/etc/init.d/blankvpn-relay", "restart"], 45).returncode:
            raise ValueError("Tor updated, but the public relay did not restart. Check its service status.")
    return _tor_write("complete", "Native Tor packages updated from the iStoreOS feeds.",
                      installed={name: installed[name] for name in prior}, packages=packages, available=False)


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
    with _open(asset["browser_download_url"], asset["size"] + 1) as response, destination.open("xb") as out:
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
    disk = Path("/overlay") if Path("/overlay").is_mount() else Path("/")
    # HTTPS DNS fallback stages a second checked copy before the final package.
    download_bytes = 8 * 1024 * 1024 + 2 * sum(asset["size"] for _, _, asset in wanted)
    staging = Path("/tmp")
    try:
        _space(staging, download_bytes)
    except ValueError:
        # Small routers may have a tiny RAM-backed /tmp but enough writable flash.
        _space(disk, download_bytes + 64 * 1024 * 1024)
        staging = disk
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
            # All ordinary dependencies are already present in an upgrade.
            # Do not make a verified local APK transaction depend on feeds or
            # on the router DNS that prevented the update check in the first place.
            apply = ["apk", "add", "--no-network", "--allow-untrusted", *files]
            preview = ["apk", "add", "--simulate", "--no-network", "--allow-untrusted", *files]
        if _run(preview, 120).returncode:
            if manager == "apk":
                raise ValueError("Installed iStoreOS dependencies cannot satisfy this update. Update system packages before retrying.")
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
    if verb == "tor_update_status":
        return tor_status()
    if verb == "tor_update_check":
        if (_busy() or status()["stage"] in ("queued", "downloading", "installing")
                or tor_status()["stage"] in ("queued", "checking", "installing")):
            raise ValueError("Another update is running.")
        try:
            plan = _tor_plan()
        except ValueError as error:
            _tor_write("failed", str(error)[:320])
            raise
        return _tor_write("checked", plan["message"], **{k: v for k, v in plan.items() if k != "message"})
    if verb == "tor_update_install":
        if (_busy() or status()["stage"] in ("queued", "downloading", "installing")
                or tor_status()["stage"] in ("queued", "checking", "installing")):
            raise ValueError("Another update is running.")
        checked = tor_status()
        if (not checked.get("available") or checked.get("stage") != "checked" or
                time.time() - checked.get("updated", 0) > 1800):
            raise ValueError("Check the native Tor packages before updating them.")
        state.save(ROOT / "request.json", {"kind": "tor"})
        answer = _tor_write("queued", "Starting the native Tor updater.",
                            installed=checked.get("installed", {}), packages=checked.get("packages", []), available=True)
        try:
            started = _run(["/etc/init.d/blankvpn-update", "start"])
            if started.returncode:
                raise ValueError("Could not start the Tor updater.")
        except (OSError, ValueError, subprocess.TimeoutExpired):
            _tor_write("failed", "Could not start the Tor updater.")
            raise ValueError("Could not start the Tor updater.")
        return answer
    if verb not in ("update_install", "update_check"):
        raise ValueError("Unknown update operation.")
    current = status()
    if tor_status()["stage"] in ("queued", "checking", "installing"):
        raise ValueError("A native Tor update is running.")
    if current["stage"] in ("queued", "downloading", "installing") or _busy():
        if verb == "update_check":
            return current
        raise ValueError("Another update is running.")
    plan, _ = _plan()
    if verb == "update_check":
        return _write("checked", **plan)
    if args.get("version") != plan["version"] or not plan["available"]:
        raise ValueError("Select an available newer release.")
    state.save(ROOT / "request.json", {"kind": "bundle", "version": plan["version"]})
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
        if intent.get("kind") == "tor":
            try:
                _tor_upgrade()
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                message = str(error) if isinstance(error, ValueError) else "Check network access and the native package feeds."
                _tor_write("failed", message[:320])
            return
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
