from pathlib import Path
import sys
import struct
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files/usr/lib/blankvpn"))
import health
import state
import supervisor


class GroupHealth(unittest.TestCase):
    def test_group_stays_on_healthy_member_then_wraps_in_saved_order(self):
        members = ["one", "two", "three"]
        self.assertEqual(supervisor.next_group_member(members, "two", {"one", "two", "three"}), "two")
        self.assertEqual(supervisor.next_group_member(members, "two", {"one", "three"}), "three")
        self.assertEqual(supervisor.next_group_member(members, "three", {"one", "two"}), "one")
        self.assertIsNone(supervisor.next_group_member(members, "three", set()))

    def test_group_keeps_selection_while_all_members_fail(self):
        nodes = [{"id": name, "kind": "vpn"} for name in ("one", "two", "three")]
        cfg = state.defaults()
        cfg["servers"] = nodes
        cfg["groups"] = [{"id": "group", "servers": [n["id"] for n in nodes]}]
        selected = {"group": "two"}
        records = {n["id"]: {"ready": False} for n in nodes}
        proof = {n["id"]: health.observe(None, n, True, time.time()) for n in nodes}
        with patch.object(health, "records", return_value=proof):
            self.assertNotIn("group", supervisor.group_exits(cfg, {"group"}, records, selected))
            self.assertEqual(selected["group"], "two")
            records["three"] = {"ready": True}
            self.assertEqual(supervisor.group_exits(cfg, {"group"}, records, selected)["group"]["member"], "three")

    def test_mysterium_proxy_group_advances_and_holds_working_exit(self):
        nodes = [{"id": name, "kind": "proxy", "provider": "mysterium", "core": "mihomo",
                  "config": {"server": name}} for name in ("one", "two", "three")]
        cfg = state.defaults()
        cfg["servers"] = nodes
        cfg["groups"] = [{"id": "myst", "servers": [node["id"] for node in nodes]}]
        selected = {"myst": "one"}
        records = {node["id"]: {"ready": True} for node in nodes}
        now = time.time()
        proof = {node["id"]: health.observe(None, node, True, now) for node in nodes}
        proof["one"] = health.observe(proof["one"], nodes[0], False, now)
        proof["one"] = health.observe(proof["one"], nodes[0], False, now)
        with patch.object(health, "records", return_value=proof):
            self.assertEqual(supervisor.group_exits(cfg, {"myst"}, records, selected)["myst"]["member"], "two")
            proof["one"] = health.observe(proof["one"], nodes[0], True, now)
            self.assertEqual(supervisor.group_exits(cfg, {"myst"}, records, selected)["myst"]["member"], "two")
            proof["two"] = health.observe(proof["two"], nodes[1], False, now)
            proof["two"] = health.observe(proof["two"], nodes[1], False, now)
            self.assertEqual(supervisor.group_exits(cfg, {"myst"}, records, selected)["myst"]["member"], "three")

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
             patch.object(health.proxy_runtime, "_load", return_value={"socks_port": 30200, "dns_port": 30201}), \
             patch.object(health, "client_dns", return_value=True), \
             patch.object(health, "_curl", side_effect=[None, b"<html>error</html>", b"{}"]):
            self.assertFalse(health.check(node))

    def test_unusable_client_dns_never_passes_just_because_https_works(self):
        node = {"id": "one", "kind": "proxy", "core": "mihomo"}
        with patch.object(health.proxy_runtime, "status", return_value={"ready": True}), \
             patch.object(health.proxy_runtime, "_load", return_value={"dns_port": 30201, "socks_port": 30200}), \
             patch.object(health, "client_dns", return_value=False) as dns, patch.object(health, "_curl") as curl:
            self.assertFalse(health.check(node))
            dns.assert_called_once_with(30201)
            curl.assert_not_called()

    def test_dns_reply_requires_a_matching_public_a_answer(self):
        token = b"BU"
        header = token + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 20, 4)
        prefix = header + health._QUESTION + answer
        reply = prefix + bytes([93, 184, 216, 34])
        self.assertTrue(health._public_answer(reply, token))
        for invalid in [reply[:-1], prefix + bytes([192,168,0,1]), b"xx" + reply[2:],
                        reply.replace(b"example", b"invalid"), reply[:2] + b"\x83" + reply[3:],
                        header + health._QUESTION + b"\xff\xff" + answer[2:] + reply[-4:]]:
            self.assertFalse(health._public_answer(invalid, token))

    def test_assigned_proxy_requires_health_even_with_no_groups(self):
        node = {"id":"proxy1", "kind":"proxy", "core":"mihomo"}
        cfg = state.defaults()
        cfg["enabled"] = True
        cfg["network"].update(enabled=True, coverage="whole", mode="full", server=node["id"])
        cfg["servers"] = [node, {"id":"unused", "kind":"proxy"}]
        with patch.object(state, "load", return_value=cfg):
            self.assertEqual(health._wanted(), {"proxy1":node})
        local = {"proxy1":{"ready":True, "dns_port":30201}}
        with patch.object(health, "records", return_value={}):
            self.assertFalse(supervisor.group_exits(cfg, {"proxy1"}, local)["proxy1"]["ready"])
        proof = health.observe(None, node, True, time.time())
        with patch.object(health, "records", return_value={"proxy1":proof}):
            self.assertTrue(supervisor.group_exits(cfg, {"proxy1"}, local)["proxy1"]["ready"])


if __name__ == "__main__":
    unittest.main()
