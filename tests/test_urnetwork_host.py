"""Host operations must keep identity private and never start without sign-in."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files/usr/lib/blankvpn"))
import urnetwork_host as host


class Host(unittest.TestCase):
    def test_supported_architectures_are_pinned(self):
        self.assertEqual(set(host.SHA256), {"x86_64", "aarch64"})
        self.assertTrue(all(len(value) == 64 for value in host.SHA256.values()))

    def test_start_requires_installed_signed_in_provider(self):
        with patch.object(host, "status", return_value={"installed": False, "signed_in": False}), \
                patch.object(host, "_run") as run:
            with self.assertRaisesRegex(ValueError, "Install the provider"):
                host.start()
        run.assert_not_called()

    def test_status_excludes_provider_identity(self):
        raw = {"signed_in": True, "running": True, "connected": True,
               "registered": True, "version": "2026.12.8", "state_dir": "/secret",
               "jwt": "must-not-leak"}
        with patch.object(host.os, "uname", return_value=SimpleNamespace(machine="aarch64")), \
                patch.object(host.Path, "is_file", return_value=True), \
                patch.object(host.Path, "is_symlink", return_value=False), \
                patch.object(host, "_run", side_effect=[SimpleNamespace(returncode=0),
                     SimpleNamespace(returncode=0, stdout=json.dumps(raw))]):
            result = host.status()
        self.assertTrue(result["connected"])
        self.assertNotIn("secret", json.dumps(result))
        self.assertNotIn("jwt", result)


if __name__ == "__main__":
    unittest.main()
