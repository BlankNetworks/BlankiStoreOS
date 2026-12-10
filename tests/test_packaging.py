import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import package


class PackageTests(unittest.TestCase):
    def test_reproducible_ipk_and_installer_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            first = package.app_package(base)
            contents = first.read_bytes()
            self.assertEqual(package.app_package(base).read_bytes(), contents)
            with tarfile.open(fileobj=io.BytesIO(contents), mode="r:gz") as archive:
                self.assertEqual(archive.extractfile("./debian-binary").read(), b"2.0\n")
                control = archive.extractfile("./control.tar.gz").read()
                with tarfile.open(fileobj=io.BytesIO(control), mode="r:gz") as meta:
                    self.assertIn(b"Architecture: all\n", meta.extractfile("./control").read())
                    self.assertEqual(meta.getmember("./postinst").mode, 0o755)
                data = archive.extractfile("./data.tar.gz").read()
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as payload:
                    menu = json.load(payload.extractfile("./usr/share/luci/menu.d/luci-app-blankvpn.json"))
                    view = menu["admin/services/blankvpn"]["action"]["path"]
                    self.assertRegex(view, r"^blankvpn/dashboard-[0-9a-f]{12}$")
                    self.assertIsNotNone(payload.extractfile("./www/luci-static/resources/view/" + view + ".js"))
            installer = package.write_installer(base, "x86_64", [first])
            dst = base / "extract"
            subprocess.run(["sh", str(installer), "--extract", str(dst)], check=True)
            self.assertEqual((dst / first.name).read_bytes(), contents)
            with installer.open("ab") as stream:
                stream.write(b"altered")
            result = subprocess.run(["sh", str(installer), "--extract", str(dst)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"corrupt", result.stderr)

    def test_reject_foreign_os_architecture_and_dynamic_loaders(self):
        raw = bytearray(120)
        raw[:8] = b"\x7fELF\x02\x01\x01\x00"
        struct.pack_into("<H", raw, 18, 183)
        struct.pack_into("<Q", raw, 32, 64)
        struct.pack_into("<HH", raw, 54, 56, 1)
        package.validate_linux_elf(raw, "arm64")
        with self.assertRaises(ValueError):
            package.validate_linux_elf(raw, "amd64")
        raw[7] = 9  # FreeBSD
        with self.assertRaises(ValueError):
            package.validate_linux_elf(raw, "arm64")
        raw[7] = 0
        struct.pack_into("<I", raw, 64, 3)  # PT_INTERP
        with self.assertRaises(ValueError):
            package.validate_linux_elf(raw, "arm64")


if __name__ == "__main__":
    unittest.main()
