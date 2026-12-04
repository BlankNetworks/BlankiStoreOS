import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files/usr/lib/blankvpn"))
import control
import extras
import list_store
import state


class MultiPathListTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.etc = Path(directory.name) / "etc"
        for module, attr, path in ((state, "ETC", self.etc), (state, "RUN", Path(directory.name) / "run"),
                                   (extras, "STATE", self.etc)):
            context = patch.object(module, attr, path)
            context.start()
            self.addCleanup(context.stop)

    def test_reserved_row_get_assign_unassign_and_contents_guard(self):
        managed, = control.public(fast=True)["lists"]
        ident = managed["id"]
        self.assertEqual(ident, list_store.CHINA_ID)
        self.assertTrue(managed["managed"])
        with self.assertRaisesRegex(ValueError, "Download China"):
            control.dispatch("list_destination", {"id": ident, "server": "direct"})
        self.assertEqual(state.load()["lists"], [])
        self.etc.mkdir(exist_ok=True)
        snapshot = {"domains": ["example.cn"], "networks": ["2001:db8::/32"]}
        (self.etc / "china-rules.json.gz").write_bytes(gzip.compress(json.dumps(snapshot).encode()))
        response = control.dispatch("list_destination", {"id": ident, "server": "direct"})
        self.assertEqual(response["list"]["cidr_count"], 1)
        self.assertEqual(response["list"]["domain_count"], 1)
        self.assertEqual(state.load()["lists"][0]["server"], "direct")
        for action in ("list_save", "list_delete"):
            with self.assertRaisesRegex(ValueError, "managed"):
                control.dispatch(action, {"id": ident, "domains": ["hijack.test"]})
        control.dispatch("list_destination", {"id": ident, "server": ""})
        self.assertEqual(control.public(fast=True)["lists"][0]["server"], "")

    def test_legacy_china_list_keeps_manual_entries_and_policy(self):
        self.etc.mkdir()
        (self.etc / "china-rules.json.gz").write_bytes(gzip.compress(b'{"domains":["example.cn"],"networks":[]}'))
        cfg = state.defaults()
        cfg["lists"] = [{"id": "old", "name": "Mine", "server": "direct", "builtin": "china", "domains": ["my.site"]}]
        cfg["network"]["list_ids"] = ["old"]
        state.save(self.etc / "config.json", cfg)
        old, managed = control.public(fast=True)["lists"]
        self.assertFalse(old["managed"])
        self.assertTrue(managed["managed"])
        self.assertEqual(extras.expand_lists(cfg)["lists"][0]["domains"], ["my.site", "example.cn"])
        control.dispatch("list_delete", {"id": "old"})
        self.assertEqual(state.load()["network"]["list_ids"], [])

    def test_blob_reads_backup_restore_and_small_quick_status(self):
        cfg = state.defaults()
        state.save(self.etc / "config.json", cfg)
        domains = [f"stream{i}.net" for i in range(1100)]
        ident = control.dispatch("list_save", {"name": "Media", "domains": domains, "cidrs": []})["id"]
        stored = state.load()["lists"][0]
        self.assertNotIn("domains", stored)
        self.assertEqual(stored["domain_count"], len(domains))
        self.assertFalse((state.RUN / "reload").exists())
        with patch.object(list_store, "content", side_effect=AssertionError("summary read a large blob")):
            self.assertEqual(control.public(fast=True)["lists"][0]["domain_count"], len(domains))
            result = control.dispatch("list_destination", {"id": ident, "server": "direct"})
            self.assertEqual(result["list"]["server"], "direct")
        self.assertEqual(control.dispatch("list_get", {"id": ident})["list"]["domains"], domains)
        with patch.object(extras, "_interfaces", return_value={"lan": "br-lan"}):
            exported = control.dispatch("backup_export", {})
            control.dispatch("list_delete", {"id": ident})
            blob, = (self.etc / "lists").glob("*.json.gz")
            blob.unlink()
            preview = control.dispatch("backup_preview", exported)
            control.dispatch("backup_restore", {**exported, **preview})
        self.assertEqual(control.dispatch("list_get", {"id": ident})["list"]["domains"], domains)
        blob.write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError, "missing or damaged"):
            control.dispatch("list_get", {"id": ident})
        with patch.object(extras, "_interfaces", return_value={"lan": "br-lan"}):
            preview = control.dispatch("backup_preview", exported)
            control.dispatch("backup_restore", {**exported, **preview})
        self.assertEqual(control.dispatch("list_get", {"id": ident})["list"]["domains"], domains)

    def test_overlap_rejection_precedes_assignment_commit(self):
        cfg = state.defaults()
        cfg["servers"] = [{"id": "one", "kind": "vpn"}, {"id": "two", "kind": "vpn"}]
        state.save(self.etc / "config.json", cfg)
        control.dispatch("list_save", {"name": "Apps", "domains": [".example.com"], "cidrs": ["10.1.0.0/16"], "server": "one"})
        current = control.dispatch("list_save", {"name": "Video", "domains": ["video.example.com"]})["id"]
        with self.assertRaisesRegex(ValueError, "overlaps"):
            control.dispatch("list_destination", {"id": current, "server": "two"})
        self.assertFalse(control.public(fast=True)["lists"][1]["server"])
        control.dispatch("list_save", {"id": current, "domains": [], "cidrs": ["10.1.2.0/24"]})
        with self.assertRaisesRegex(ValueError, "IP range"):
            control.dispatch("list_destination", {"id": current, "server": "two"})
        self.assertEqual(control.dispatch("list_destination", {"id": current, "server": "direct"})["list"]["server"], "direct")
