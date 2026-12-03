from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files/usr/lib/blankvpn"))
import health


class GroupHealth(unittest.TestCase):
    def test_selection_requires_fresh_evidence_for_current_profile(self):
        node = {"id": "one", "core": "mihomo", "config": {"password": "demo"}}
        self.assertFalse(health.eligible(node, None, 100))
        good = health.observe(None, node, True, 100)
        self.assertTrue(health.eligible(node, good, 103))
        self.assertFalse(health.eligible(node, good, 215))
        self.assertFalse(health.eligible(dict(node, config={"password": "rotated"}), good, 103))
        transient = health.observe(good, node, False, 130)
        self.assertTrue(health.eligible(node, transient, 140))
        dead = health.observe(transient, node, False, 160)
        self.assertFalse(health.eligible(node, dead, 160))
        self.assertTrue(health.eligible(node, health.observe(dead, node, True, 190), 190))

    def test_live_listener_with_dead_egress_fails(self):
        node = {"id": "one", "kind": "proxy", "core": "mihomo", "config": {}}
        with patch.object(health.proxy_runtime, "status", return_value={"ready": True}), \
             patch.object(health.proxy_runtime, "_load", return_value={"socks_port": 30200}), \
             patch.object(health, "_curl", side_effect=[None, b"<html>error</html>", b"{}"]):
            self.assertFalse(health.check(node))


if __name__ == "__main__":
    unittest.main()
