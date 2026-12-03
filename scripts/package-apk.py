#!/usr/bin/env python3
"""Package the same verified payloads for current iStoreOS 25.12 with APK v3."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

from package import APP, ARCHITECTURES, CORES, ROOT, VERSION, write_installer

ALPINE = "alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2"

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("arch", choices=ARCHITECTURES)
parser.add_argument("dist", type=Path)
args = parser.parse_args()
dist = args.dist.resolve()
release, revision = VERSION.rsplit("-", 1)
apkver = f"{release}-r{revision}"
pairs = [(f"{APP}_{VERSION}_all.ipk", f"{APP}-{apkver}.noarch.apk"),
         (f"{CORES}_{VERSION}_{args.arch}.ipk", f"{CORES}-{apkver}.{args.arch}.apk")]
with tempfile.TemporaryDirectory() as tmp:
    inputs = Path(tmp) / "input"
    outputs = Path(tmp) / "output"
    inputs.mkdir()
    outputs.mkdir()
    for filename, _ in pairs:
        shutil.copyfile(dist / filename, inputs / filename)
    subprocess.run(["docker", "run", "--rm", "--network", "none",
                    "-v", f"{inputs}:/input:ro", "-v", f"{outputs}:/output",
                    "-v", f"{ROOT / 'scripts/mkapk.sh'}:/mkapk.sh:ro",
                    ALPINE, "/bin/sh", "/mkapk.sh"], check=True)
    for _, filename in pairs:
        shutil.copyfile(outputs / filename, dist / filename)
    packages = [dist / filename for _, filename in pairs]
    print(write_installer(dist, args.arch, packages, series="25.12"))
