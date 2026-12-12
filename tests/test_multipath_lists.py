import gzip
import hashlib
import io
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
import routing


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
        managed, youtube, apple, google = control.public(fast=True)["lists"]
        ident = managed["id"]
        self.assertEqual(ident, list_store.CHINA_ID)
        self.assertTrue(managed["managed"])
        self.assertEqual(youtube["id"], list_store.YOUTUBE_ID)
        self.assertTrue(youtube["managed"])
        self.assertEqual((apple["id"], google["id"]), (list_store.APPLE_ID, list_store.GOOGLE_ID))
        self.assertTrue(apple["managed"] and google["managed"])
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
        with self.assertRaisesRegex(ValueError, "Send both"):
            control.dispatch("list_save", {"id": ident, "domains": ["hijack.test"]})
        with self.assertRaisesRegex(ValueError, "cannot be removed"):
            control.dispatch("list_delete", {"id": ident})
        control.dispatch("list_destination", {"id": ident, "server": ""})
        self.assertEqual(control.public(fast=True)["lists"][0]["server"], "")

    def test_fixed_rows_keep_order_and_names_without_changing_saved_destinations(self):
        rows = [{"id": list_store.NETFLIX_ID, "name": "Netflix", "server": "netflix-exit"},
                {"id": "custom", "name": "Custom", "server": "custom-exit"},
                {"id": list_store.YOUTUBE_ID, "name": "China Rules", "builtin": "china", "server": "youtube-exit"},
                {"id": list_store.CHINA_ID, "name": "China Rules", "builtin": "china", "server": "china-exit"}]
        shown = list_store.displayed(rows)
        self.assertEqual([(row["id"], row["name"], row["server"]) for row in shown],
                         [(list_store.CHINA_ID, "China Rules", "china-exit"),
                          (list_store.YOUTUBE_ID, "Youtube + (TV & Music)", "youtube-exit"),
                          (list_store.APPLE_ID, "Apple", ""),
                          (list_store.GOOGLE_ID, "Google", ""),
                          (list_store.NETFLIX_ID, "Netflix", "netflix-exit"),
                          ("custom", "Custom", "custom-exit")])
        self.assertEqual([row.get("builtin") for row in shown[:5]],
                         ["china", "youtube", "apple", "google", None])
        self.assertEqual(rows[0]["name"], "Netflix")

    def test_apple_google_bundles_and_existing_exit_migration(self):
        bundle = Path(__file__).resolve().parents[1] / 'files/usr/share/blankvpn'
        with patch.object(extras, 'STATIC_BUNDLE', bundle):
            apple = extras.static_rules('apple')
            google = extras.static_rules('google')
            self.assertIn('apple.com', apple['domains'])
            self.assertIn('2403:300::/32', apple['cidrs'])
            self.assertGreaterEqual(len(google['domains']), 1000)
            self.assertNotIn('youtube.com', google['domains'])
            cfg = state.defaults()
            cfg['lists'] = [
                {'id': 'old-apple', 'name': 'Apple', 'server': 'direct',
                 'enabled': True, 'domains': ['apple.com', 'extra.example.com'], 'cidrs': []},
                {'id': 'old-google', 'name': 'Google Services', 'server': 'google-exit',
                 'enabled': True, 'domains': ['google.com'], 'cidrs': []},
            ]
            cfg['devices'] = [{'id': 'phone', 'list_ids': ['old-apple', 'old-google']}]
            state.save(self.etc / 'config.json', cfg)
            migrated = state.load()
            self.assertEqual([row['id'] for row in migrated['lists']],
                             [list_store.APPLE_ID, list_store.GOOGLE_ID])
            self.assertEqual([row['server'] for row in migrated['lists']], ['direct', 'google-exit'])
            self.assertIn('extra.example.com', migrated['lists'][0]['include'])
            self.assertEqual(migrated['devices'][0]['list_ids'],
                             [list_store.APPLE_ID, list_store.GOOGLE_ID])

    def test_apple_repository_update_preserves_saved_edits(self):
        bundle = Path(__file__).resolve().parents[1] / 'files/usr/share/blankvpn/apple-rules.txt'
        raw = bundle.read_bytes()
        base = 'https://raw.githubusercontent.com/BlankNetworks/OPNSenseBlankVPN/main/data/apple-rules/'
        manifest = {'format': 1, 'kind': 'apple', 'bytes': len(raw),
                    'sha256': hashlib.sha256(raw).hexdigest(), 'entries': 27,
                    'domains': 23, 'ipv4': 1, 'ipv6': 3}
        class Response(io.BytesIO):
            def __init__(self, url, content):
                super().__init__(content)
                self.url = url
            def geturl(self):
                return self.url
        def download(url, timeout):
            content = json.dumps(manifest).encode() if url.endswith('manifest.json') else raw
            return Response(url, content)
        with patch.object(extras, 'urlopen', side_effect=download):
            result = extras.update_static('apple')
        self.assertEqual(result['source'], 'repository')
        cfg = {'lists': [{**list_store.apple_row(), 'include': ['extra.example.com'],
                          'exclude': ['apple.com'], 'server': 'direct'}]}
        expanded = extras.expand_lists(cfg)['lists'][0]
        self.assertIn('extra.example.com', expanded['domains'])
        self.assertNotIn('apple.com', expanded['domains'])
        self.assertEqual(expanded['server'], 'direct')
        manifest['sha256'] = '0' * 64
        with patch.object(extras, 'urlopen', side_effect=download):
            with self.assertRaisesRegex(ValueError, 'checksum'):
                extras.update_static('apple')
        self.assertEqual(extras.static_info('apple')['source'], 'repository')

    def test_router_public_lookup_binds_wan_address(self):
        def interface(*args, **kwargs):
            return {'ipv4-address': [{'address': '10.0.0.1'}]} if 'network.interface.lan' in args else {
                'ipv4-address': [{'address': '192.168.2.240'}]}
        with patch.object(extras, '_json_command', side_effect=interface), \
             patch.object(extras.shutil, 'which', return_value='/usr/bin/curl'), \
             patch.object(extras.subprocess, 'run') as run:
            run.return_value.stdout = '8.8.8.8\n'
            self.assertEqual(extras.router_address(), {'address': '8.8.8.8', 'scope': 'public'})
            self.assertEqual(run.call_args.args[0][run.call_args.args[0].index('--interface') + 1],
                             '192.168.2.240')

    def test_youtube_snapshot_migration_and_direct_precedence(self):
        bundle = Path(__file__).resolve().parents[1] / 'files/usr/share/blankvpn/youtube-rules'
        with patch.object(extras, 'YOUTUBE_BUNDLE', bundle):
            extras._youtube_info.cache_clear()
            info = extras.youtube_info()
            self.assertTrue(info['available'])
            self.assertEqual(info['domains'], 8)
            self.assertEqual(info['ipv4'] + info['ipv6'], 34257)
            cfg = state.defaults()
            cfg['lists'] = [{'id': 'legacy-youtube', 'name': 'YouTube', 'server': 'video',
                             'domains': ['youtube.com'], 'cidrs': []},
                            {'id': list_store.CHINA_ID, 'name': 'China Rules', 'builtin': 'china',
                             'server': 'direct', 'enabled': True}]
            cfg['devices'] = [{'id': 'phone', 'list_ids': ['legacy-youtube']}]
            state.save(self.etc / 'config.json', cfg)
            migrated = state.load()
            self.assertEqual(migrated['lists'][0]['id'], list_store.YOUTUBE_ID)
            self.assertEqual(migrated['lists'][0]['server'], 'video')
            self.assertEqual(migrated['devices'][0]['list_ids'], [list_store.YOUTUBE_ID])
            expanded = extras.expand_lists({'lists': [migrated['lists'][0]]})['lists'][0]
            self.assertEqual(len(expanded['cidrs']), 34257)
            choices = routing.selected({'mode': 'multipath', 'kill_switch': False,
                                        'list_ids': [list_store.YOUTUBE_ID, list_store.CHINA_ID]},
                                       routing.list_data([expanded, {'id': list_store.CHINA_ID, 'name': 'China Rules',
                                           'builtin': 'china', 'enabled': True, 'server': 'direct',
                                           'domains': ['example.cn'], 'cidrs': ['8.0.0.0/8']}]))
            self.assertEqual(choices[0]['id'], list_store.YOUTUBE_ID)
            with self.assertRaisesRegex(ValueError, 'cannot be removed'):
                control.dispatch('list_delete', {'id': list_store.YOUTUBE_ID})

    def test_netflix_managed_row_becomes_normal_editable_list(self):
        bundle = Path(__file__).resolve().parents[1] / 'files/usr/share/blankvpn/netflix-rules'
        with patch.object(extras, 'NETFLIX_BUNDLE', bundle):
            extras._netflix_info.cache_clear()
            info = extras.netflix_info()
            self.assertTrue(info['available'])
            self.assertEqual((info['domains'], info['ipv4'], info['ipv6']), (243, 25, 15))
            cfg = state.defaults()
            cfg['lists'] = [dict(list_store.netflix_row(), server='uk',
                                 include=['extra.example.com'], exclude=['netflix.co.uk'])]
            cfg['devices'] = [{'id': 'tv', 'list_ids': [list_store.NETFLIX_ID]}]
            state.save(self.etc / 'config.json', cfg)
            migrated = state.load()
            self.assertEqual(migrated['lists'][0]['id'], list_store.NETFLIX_ID)
            self.assertEqual(migrated['lists'][0]['server'], 'uk')
            self.assertNotIn('builtin', migrated['lists'][0])
            self.assertIn('extra.example.com', migrated['lists'][0]['domains'])
            self.assertNotIn('netflix.co.uk', migrated['lists'][0]['domains'])
            self.assertEqual(migrated['devices'][0]['list_ids'], [list_store.NETFLIX_ID])
            expanded = extras.expand_lists({'lists': migrated['lists']})['lists'][0]
            self.assertEqual((len(expanded['domains']), len(expanded['cidrs'])), (243, 40))
            self.assertFalse(control.public(fast=True)['lists'][-1]['managed'])
            control.edit_list(migrated, 'list_save', {'id': list_store.NETFLIX_ID, 'name': 'Netflix',
                                                     'domains': ['netflix.com'], 'cidrs': []})
            self.assertEqual(migrated['lists'][0]['domains'], ['netflix.com'])
            control.edit_list(migrated, 'list_delete', {'id': list_store.NETFLIX_ID})
            self.assertEqual(migrated['lists'], [])

    def test_managed_additions_and_exclusions_survive_snapshot_update(self):
        self.etc.mkdir()
        snapshot = self.etc / "china-rules.json.gz"
        snapshot.write_bytes(gzip.compress(b'{"domains":["example.cn"],"networks":["203.0.113.0/24"]}'))
        state.save(self.etc / "config.json", state.defaults())
        ident = list_store.CHINA_ID
        control.dispatch("list_save", {"id": ident, "include": ["extra.cn", "198.51.100.0/24"],
                                       "exclude": ["example.cn", "203.0.113.0/24"]})
        stored = state.load()["lists"][0]
        self.assertEqual(stored["include"], ["extra.cn", "198.51.100.0/24"])
        self.assertEqual(control.dispatch("list_get", {"id": ident, "overrides": True})["list"]["exclude"],
                         ["example.cn", "203.0.113.0/24"])
        current = control.dispatch("list_get", {"id": ident})["list"]
        self.assertEqual((current["domains"], current["cidrs"]), (["extra.cn"], ["198.51.100.0/24"]))
        snapshot.write_bytes(gzip.compress(b'{"domains":["example.cn","new.cn"],"networks":["203.0.113.0/24"]}'))
        after = control.dispatch("list_get", {"id": ident})["list"]
        self.assertEqual((after["domains"], after["cidrs"]), (["new.cn", "extra.cn"], ["198.51.100.0/24"]))
        with patch.object(extras, "_interfaces", return_value={"lan": "br-lan"}):
            exported = control.dispatch("backup_export", {})
            state.save(self.etc / "config.json", state.defaults())
            preview = control.dispatch("backup_preview", exported)
            control.dispatch("backup_restore", {**exported, **preview})
        restored = control.dispatch("list_get", {"id": ident, "overrides": True})["list"]
        self.assertEqual(restored["include"], ["extra.cn", "198.51.100.0/24"])
        self.assertEqual(restored["exclude"], ["example.cn", "203.0.113.0/24"])
        with self.assertRaisesRegex(ValueError, "1,000"):
            control.dispatch("list_save", {"id": ident, "include": [f"site{i}.cn" for i in range(1001)], "exclude": []})

    def test_youtube_and_netflix_edits_apply_to_their_repository_base(self):
        rows = [dict(list_store.youtube_row(), include=["music.example.com"], exclude=["youtube.com"]),
                dict(list_store.netflix_row(), include=["tv.example.com"], exclude=["netflix.com"])]
        expanded = extras.expand_lists({"lists": rows},
            youtube_snapshot={"domains": ["youtube.com", "googlevideo.com"], "networks": ["203.0.113.0/24"]},
            netflix_snapshot={"domains": ["netflix.com", "nflxvideo.net"], "networks": []})["lists"]
        self.assertEqual(expanded[0]["domains"], ["googlevideo.com", "music.example.com"])
        self.assertEqual(expanded[0]["cidrs"], ["203.0.113.0/24"])
        self.assertEqual(expanded[1]["domains"], ["nflxvideo.net", "tv.example.com"])

    def test_removing_one_existing_overlap_can_be_saved(self):
        cfg = state.defaults()
        cfg['lists'] = [
            {'id': 'british', 'name': 'British TV', 'server': 'uk', 'enabled': True,
             'domains': ['*.uk'], 'cidrs': []},
            {'id': 'netflix', 'name': 'Netflix', 'server': 'us', 'enabled': True,
             'domains': ['netflix.co.uk', 'netflix.uk', 'netflix.com'], 'cidrs': []},
        ]
        control.edit_list(cfg, 'list_save', {'id': 'netflix', 'name': 'Netflix',
                          'domains': ['netflix.uk', 'netflix.com'], 'cidrs': []})
        self.assertEqual(cfg['lists'][1]['domains'], ['netflix.uk', 'netflix.com'])
        with self.assertRaises(list_store.ListOverlapError):
            control.edit_list(cfg, 'list_save', {'id': 'netflix', 'name': 'Netflix',
                              'domains': ['netflix.uk', 'netflix.com', 'new.uk'], 'cidrs': []})

    def test_legacy_china_list_keeps_manual_entries_and_policy(self):
        self.etc.mkdir()
        (self.etc / "china-rules.json.gz").write_bytes(gzip.compress(b'{"domains":["example.cn"],"networks":[]}'))
        cfg = state.defaults()
        cfg["lists"] = [{"id": "old", "name": "Mine", "server": "direct", "builtin": "china", "domains": ["my.site"]}]
        cfg["network"]["list_ids"] = ["old"]
        state.save(self.etc / "config.json", cfg)
        managed, youtube, apple, google, old = control.public(fast=True)["lists"]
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
            self.assertEqual(next(row for row in control.public(fast=True)["lists"] if row["id"] == ident)["domain_count"], len(domains))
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
        with self.assertRaises(list_store.ListOverlapError) as domain_error:
            control.dispatch("list_destination", {"id": current, "server": "two"})
        self.assertEqual(domain_error.exception.details[0],
                         {"kind": "domain", "list": "Video", "entry": "video.example.com",
                          "otherEntry": "*.example.com", "otherList": "Apps"})
        self.assertFalse(next(row for row in control.public(fast=True)["lists"] if row["id"] == current)["server"])
        control.dispatch("list_save", {"id": current, "domains": [], "cidrs": ["10.1.2.0/24"]})
        with self.assertRaises(list_store.ListOverlapError) as range_error:
            control.dispatch("list_destination", {"id": current, "server": "two"})
        self.assertEqual(range_error.exception.details[0]["entry"], "10.1.2.0/24")
        self.assertEqual(range_error.exception.details[0]["otherList"], "Apps")
        self.assertEqual(control.dispatch("list_destination", {"id": current, "server": "direct"})["list"]["server"], "direct")

    def test_destination_switch_checks_only_newly_conflicting_lists(self):
        cfg = state.defaults()
        cfg["servers"] = [{"id": name, "kind": "vpn"} for name in ("one", "two", "three")]
        cfg["lists"] = [
            {"id": "a", "name": "A", "server": "one", "domains": ["example.com"]},
            {"id": "b", "name": "B", "server": "one", "domains": ["example.com"]},
            {"id": "c", "name": "C", "server": "two", "domains": ["other.example"]},
        ]
        with patch.object(extras, "expand_lists", side_effect=AssertionError("unneeded list expansion")):
            control.edit_list(cfg, "list_destination", {"id": "c", "server": "three"})
        self.assertEqual(cfg["lists"][2]["server"], "three")
        with self.assertRaises(list_store.ListOverlapError):
            control.edit_list(cfg, "list_destination", {"id": "a", "server": "three"})

    def test_assigned_server_can_join_group_and_group_can_route_list(self):
        cfg = state.defaults()
        cfg["servers"] = [{"id": name, "kind": "vpn"} for name in ("one", "two")]
        cfg["devices"] = [{"id": "phone", "name": "Phone", "ip": "10.0.0.28",
                           "mode": "multipath", "server": "one"}]
        cfg["lists"] = [{"id": "video", "name": "Video", "domains": ["video.example"], "server": "one"}]
        state.save(self.etc / "config.json", cfg)
        group = control.dispatch("group_save", {"name": "Failover", "servers": ["one", "two"]})["id"]
        result = control.dispatch("list_destination", {"id": "video", "server": group})
        self.assertEqual(result["list"]["server"], group)
