#!/usr/bin/env python3
"""Inspect both IPKs and execute all bundled cores on a matching Linux CI runner."""
import argparse
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

from package import ARCHITECTURES, BIN_DIR, LOCK, VERSION, validate_linux_elf

parser = argparse.ArgumentParser()
parser.add_argument("dist", type=Path)
parser.add_argument("arch", choices=ARCHITECTURES)
parser.add_argument("--execute", action="store_true")
args = parser.parse_args()
dist = args.dist.resolve()
installer, = dist.glob("*-24.10-*.run")
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    subprocess.run(["sh", str(installer), "--extract", str(root)], check=True)
    for ipk in sorted(dist.glob("*.ipk")):
        assert ipk.read_bytes() == (root / ipk.name).read_bytes(), ipk
        with tarfile.open(ipk, "r:gz") as outer:
            assert outer.extractfile("./debian-binary").read() == b"2.0\n"
            control = outer.extractfile("./control.tar.gz").read()
            with tarfile.open(fileobj=io.BytesIO(control), mode="r:gz") as archive:
                meta = archive.extractfile("./control").read().decode()
            assert f"Version: {VERSION}\n" in meta
            payload = outer.extractfile("./data.tar.gz").read()
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            if ipk.name.startswith("luci-app-"):
                assert "Architecture: all\n" in meta
                for path in ["./etc/init.d/blankvpn", "./usr/share/rpcd/acl.d/luci-app-blankvpn.json",
                             "./usr/share/luci/menu.d/luci-app-blankvpn.json"]:
                    assert archive.getmember(path).isfile(), path
                continue
            assert f"Architecture: {args.arch}\n" in meta
            for core, record in LOCK.items():
                member = archive.getmember("./" + str(BIN_DIR / core))
                assert member.mode == 0o755
                binary = archive.extractfile(member).read()
                validate_linux_elf(binary, ARCHITECTURES[args.arch])
                if args.execute:
                    exe = root / core
                    exe.write_bytes(binary)
                    exe.chmod(0o755)
                    flag = {"mihomo": "-v", "tun2socks": "--version"}.get(core, "version")
                    version = subprocess.check_output([str(exe), flag], stderr=subprocess.STDOUT, text=True)
                    assert record["tag"].lstrip("v") in version, version
                    print(version.splitlines()[0])
    if args.execute:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
        from proxy_core_smoke import smoke
        smoke(root)
