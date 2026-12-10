#!/usr/bin/env python3
"""Build iStoreOS 24.10 opkg packages without building a firmware image."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT / "packaging"
VERSION = (PACKAGING / "version").read_text().strip()
APP = "luci-app-blankvpn"
CORES = "blankvpn-cores"
ARCHITECTURES = {
    "x86_64": "amd64",
    "aarch64_generic": "arm64",
    "aarch64_cortex-a53": "arm64",
    "aarch64_cortex-a72": "arm64",
    "aarch64_cortex-a76": "arm64",
}
BIN_DIR = Path("usr/libexec/blankvpn")
NOTICE_DIR = Path("usr/share/licenses/blankvpn-cores")
LOCK = json.loads((PACKAGING / "cores.json").read_text())
EPOCH = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            sha.update(chunk)
    return sha.hexdigest()


def tar_bytes(entries):
    """Build root-owned, reproducible GNU tar members, including their parents."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as archive:
        parents = set()
        for name, _, _ in entries:
            parents.update(Path(name).parents)
        for parent in sorted(parents - {Path(".")}):
            member = tarfile.TarInfo("./" + str(parent))
            member.mtime = EPOCH
            member.mode = 0o755
            member.type = tarfile.DIRTYPE
            archive.addfile(member)
        for name, data, mode in entries:
            member = tarfile.TarInfo("./" + str(name))
            member.mtime = EPOCH
            member.mode = mode
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    raw = buf.getvalue()
    return gzip.compress(raw, compresslevel=6, mtime=0)


def write_ipk(out, name, arch, entries, deps, title, hooks=()):
    total_size = sum(len(data) for _, data, _ in entries)
    dependencies = "Depends: " + ", ".join(deps) + "\n" if deps else ""
    control = (
        f"Package: {name}\nVersion: {VERSION}\nArchitecture: {arch}\n"
        f"{dependencies}Section: net\nPriority: optional\n"
        f"Installed-Size: {total_size}\nMaintainer: BlankNetworks\n"
        f"Source: https://github.com/BlankNetworks/BlankiStoreOS\nDescription: {title}\n"
    )
    meta = [("control", control.encode(), 0o644), *hooks]
    members = [("debian-binary", b"2.0\n", 0o644),
               ("control.tar.gz", tar_bytes(meta), 0o644),
               ("data.tar.gz", tar_bytes(entries), 0o644)]
    # Upstream iStoreOS scripts/ipkg-build uses a gzip-compressed outer tar.
    package = out / f"{name}_{VERSION}_{arch}.ipk"
    package.write_bytes(tar_bytes(members))
    return package


def app_package(out):
    files = ROOT / "files"
    data = []
    conffiles = []
    view = Path("www/luci-static/resources/view/blankvpn/dashboard.js")
    css = Path("www/luci-static/resources/blankvpn/dashboard.css")
    view_digest = hashlib.sha256((files / view).read_bytes() + (files / css).read_bytes()).hexdigest()[:12]
    view_name = f"dashboard-{view_digest}"
    for path in sorted(files.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"Unexpected symlink in installed payload: {path}")
        if not path.is_file() or any(p.startswith(".") or p == "__pycache__" for p in path.relative_to(files).parts) or path.suffix == ".pyc":
            continue
        target = path.relative_to(files).as_posix()
        raw = path.read_bytes()
        if target == view.as_posix():
            target = (view.parent / (view_name + ".js")).as_posix()
        elif target == "usr/share/luci/menu.d/luci-app-blankvpn.json":
            menu = json.loads(raw)
            menu["admin/services/blankvpn"]["action"]["path"] = "blankvpn/" + view_name
            raw = (json.dumps(menu, indent=2) + "\n").encode()
        # Enforce script entry point mode on any GitHub/API checkout.
        mode = 0o755 if raw.startswith(b"#!") or target.startswith("etc/init.d/") else 0o644
        data.append((target, raw, mode))
        if target.startswith("etc/config/"):
            conffiles.append("/" + target)
    if not data:
        raise ValueError("Package payload is empty")
    data.append(("usr/share/licenses/luci-app-blankvpn/LICENSE", (ROOT / "LICENSE").read_bytes(), 0o644))
    hooks = []
    if conffiles:
        hooks.append(("conffiles", ("\n".join(conffiles) + "\n").encode(), 0o644))
    for phase in ["prerm", "postinst", "postrm"]:
        hooks.append((phase, (PACKAGING / phase).read_bytes(), 0o755))
    deps = (PACKAGING / "depends").read_text().splitlines()
    return write_ipk(out, APP, "all", data, deps, "Blank VPN & Proxy for iStoreOS", hooks)


def acquire(cache, repo, tag, asset):
    path = cache / asset["archive"]
    if not path.is_file():
        url = f"https://github.com/{repo}/releases/download/{tag}/{path.name}"
        with tempfile.NamedTemporaryFile(dir=cache, delete=False) as tmp:
            part = Path(tmp.name)
        try:
            subprocess.run(["curl", "--fail", "--location", "--retry", "3", "--proto", "=https",
                            "--proto-redir", "=https", "--output", str(part), url], check=True)
            if digest(part) != asset["sha256"]:
                raise ValueError(f"SHA-256 mismatch for downloaded {path.name}")
            part.replace(path)
        finally:
            part.unlink(missing_ok=True)
    if digest(path) != asset["sha256"]:
        raise ValueError(f"SHA-256 mismatch for cached {path.name}")
    return path


def validate_linux_elf(binary, arch):
    """Reject swapped 32-bit, dynamic-loader dependent or foreign OS binaries."""
    if len(binary) < 64 or binary[:6] != b"\x7fELF\x02\x01" or binary[7] not in (0, 3):
        raise ValueError("Expected a Linux 64-bit little-endian ELF")
    machine, = struct.unpack_from("<H", binary, 18)
    if machine != {"amd64": 62, "arm64": 183}[arch]:
        raise ValueError(f"ELF is for the wrong CPU, expected {arch}")
    phoff, = struct.unpack_from("<Q", binary, 32)
    phsize, phnum = struct.unpack_from("<HH", binary, 54)
    if phsize < 56 or not phnum or phoff + phsize * phnum > len(binary):
        raise ValueError("Invalid ELF program header table")
    for i in range(phnum):
        if struct.unpack_from("<I", binary, phoff + i * phsize)[0] == 3:
            raise ValueError("The core needs a dynamic loader. Expected a static Linux binary.")


def build_sing_box(record, cpu):
    """Follow the reference port's pure-Go build, pinned to the exact upstream commit."""
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "src"
        exe = Path(tmp) / "sing-box"
        repo = f"https://github.com/{record['repository']}.git"
        subprocess.run(["git", "clone", "--depth", "1", "--branch", record["tag"], repo, str(src)], check=True)
        if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=src, text=True).strip() != record["commit"]:
            raise ValueError("sing-box source tag no longer matches its pinned commit")
        env = dict(os.environ, GOOS="linux", GOARCH=cpu, GOAMD64="v1", GOARM64="v8.0", CGO_ENABLED="0",
                   GOTOOLCHAIN="auto", GOPRIVATE="", GONOSUMDB="", GOSUMDB="sum.golang.org")
        version = record["tag"].removeprefix("v")
        subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                        "-tags", ",".join(record["tags"]), "-ldflags",
                        f"-s -w -X github.com/sagernet/sing-box/constant.Version={version}",
                        "-o", str(exe), "./cmd/sing-box"], cwd=src, env=env, check=True)
        return exe.read_bytes()


def unpack_core(cache, record, cpu):
    asset = record["assets"][cpu]
    path = acquire(cache, record["repository"], record["tag"], asset)
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            return archive.read(asset["member"])
    return gzip.decompress(path.read_bytes())

def core_package(out, cache, arch):
    cpu = ARCHITECTURES[arch]
    entries = []
    sources = []
    for name, record in LOCK.items():
        print(f"Preparing {name} {record['tag']} for Linux {cpu}", flush=True)
        binary = build_sing_box(record, cpu) if name == "sing-box" else unpack_core(cache, record, cpu)
        validate_linux_elf(binary, cpu)
        entries.append((str(BIN_DIR / name), binary, 0o755))
        entries.append((str(NOTICE_DIR / (name + ".txt")), (PACKAGING / "licenses" / (name + ".txt")).read_bytes(), 0o644))
        sources.append(f"{name} {record['tag']} https://github.com/{record['repository']}/tree/{record['tag']}")
    entries.append((str(NOTICE_DIR / "SOURCES"), ("\n".join(sources) + "\n").encode(), 0o644))
    return write_ipk(out, CORES, arch, entries, [], "Blank VPN Linux proxy and TUN cores")


def write_installer(out, arch, packages, series="24.10"):
    with tempfile.TemporaryDirectory() as tmp:
        tar = Path(tmp) / "payload.tar"
        with tarfile.open(tar, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for pkg in packages:
                member = tarfile.TarInfo(pkg.name)
                member.size = pkg.stat().st_size
                member.mtime = EPOCH
                member.mode = 0o644
                with pkg.open("rb") as source:
                    archive.addfile(member, source)
        header = (PACKAGING / "installer.sh.in").read_text()
        header = header.replace("@LINE@", str(header.count("\n") + 1)).replace("@HASH@", digest(tar)).replace("@ARCH@", arch)
        header = header.replace("@SERIES@", series).replace("@MANAGER@", "apk" if series == "25.12" else "opkg")
        package_version = VERSION if series == "24.10" else VERSION.rsplit("-", 1)[0] + "-r" + VERSION.rsplit("-", 1)[1]
        header = header.replace("@PACKAGE_VERSION@", package_version)
        dest = out / f"blankvpn-{VERSION}-istoreos-{series}-{arch}.run"
        with dest.open("wb") as target, tar.open("rb") as source:
            target.write(header.encode())
            shutil.copyfileobj(source, target)
        dest.chmod(0o755)
        return dest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=list(ARCHITECTURES), help="also build core IPK and iStore .run")
    parser.add_argument("--cache", type=Path, default=ROOT / ".cache/cores")
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    app = app_package(args.out)
    print(app)
    if args.arch:
        args.cache.mkdir(parents=True, exist_ok=True)
        cores = core_package(args.out, args.cache, args.arch)
        print(cores)
        print(write_installer(args.out, args.arch, [cores, app]))


if __name__ == "__main__":
    main()
