import tempfile
import json
import os
import sys
import unittest
import signal
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files/usr/lib/blankvpn"))
import routing as r


class Routing(unittest.TestCase):
    def setUp(self):
        self.cfg = {"enabled": True, "network": {"coverage": "whole", "interfaces": ["lan"],
                    "mode": "combined", "server": "west", "kill_switch": True},
                    "lists": [{"id": "media", "domains": ["*.Example.COM"], "cidrs": ["192.0.2.1"],
                               "server": "east"}], "devices": []}
        self.exits = {"west": {"device": "wg0", "ready": True, "dns": "10.64.0.1"},
                      "east": {"device": "bv1", "ready": True, "dns_port": 45555}}
        self.devs = {"lan": "br-lan", "tailscale0": "tailscale0"}

    def render(self, old=None):
        r.validate(self.cfg)
        return r.render(self.cfg, self.exits, {"west": 1, "east": 2}, self.devs,
                        r.networks(["192.168.1.0/24"]), old or {})

    def test_drop_without_wan_fallback(self):
        del self.exits["east"]
        nft, forward, dns = self.render()
        self.assertRegex(nft, r"ip daddr @n4_[a-f0-9]+ drop")
        self.assertIn("meta nfproto ipv6 drop", nft)
        self.assertIn('oifname != "wg0" counter drop', nft)
        self.assertIn("server=/example.com/\n", next(iter(dns)))
        self.assertNotIn("1.1.1.1@bv1", next(iter(dns)))
        self.assertIn("server=10.64.0.1@wg0", next(iter(dns)))

    def test_default_connection_follows_explicit_device_rule(self):
        self.cfg["network"].update(coverage="devices", enabled=True)
        self.cfg["default_connection"] = {"mode": "combined", "server": "west", "kill_switch": True}
        self.cfg["devices"] = [{"interface": "lan", "ip": "192.168.1.20", "mode": "off"}]
        nft, _, _ = self.render()
        explicit = 'iifname "br-lan" ip saddr 192.168.1.20 goto'
        fallback = 'iifname "br-lan" goto'
        self.assertLess(nft.index(explicit), nft.index(fallback))
        self.assertIn('meta nfproto ipv4 meta mark set', nft)
        self.assertEqual(len([s for s, _ in r.policies(self.cfg, self.devs) if s == 'iifname "br-lan"']), 1)

    def test_stun_uses_base_exit_before_direct_google_list(self):
        self.cfg["lists"] = [{"id": "google", "name": "Google", "builtin": "google",
                              "domains": ["stun.l.google.com"], "cidrs": ["74.125.0.0/16"],
                              "server": "direct"}]
        self.cfg["network"]["kill_switch"] = False
        for mode in ("full", "combined"):
            with self.subTest(mode=mode):
                self.cfg["network"]["mode"] = mode
                nft, _, _ = self.render()
                stun = "udp dport { 3478, 5349, 19302-19309 } meta mark set"
                direct = "ip daddr @n4_"
                self.assertLess(nft.index(stun), nft.index(direct))
                self.assertIn("meta nfproto ipv6 udp dport { 3478, 5349, 19302-19309 } drop", nft)
                del self.exits["west"]
                down, _, _ = self.render()
                self.assertIn("meta nfproto ipv4 udp dport { 3478, 5349, 19302-19309 } drop", down)
                self.exits["west"] = {"device": "wg0", "ready": True, "dns": "10.64.0.1"}

    def test_named_device_inherits_default_route(self):
        self.cfg["network"].update(coverage="devices", enabled=True)
        self.cfg["default_connection"] = {"mode": "multipath", "server": "", "kill_switch": False}
        self.cfg["devices"] = [{"interface": "lan", "ip": "192.168.1.44",
                                "mac": "02:00:00:00:00:44", "name": "Deeper Air", "mode": "inherit"}]
        policies = r.policies(self.cfg, self.devs)
        self.assertEqual([selector for selector, _ in policies], ['iifname "br-lan"'])
        self.assertEqual(policies[0][1]["mode"], "multipath")
        nft, _, _ = self.render()
        self.assertIn('iifname "br-lan" goto', nft)
        self.assertNotIn('ether saddr 02:00:00:00:00:44 goto', nft)

    def test_saved_connection_reset_is_scoped(self):
        before = {"network": {"enabled": True, "interfaces": ["lan"]}, "devices": []}
        after = dict(before, default_connection={"mode": "full", "server": "west"})
        snapshot = {"interfaces": [{"name": "lan", "addresses": ["192.168.1.1/24", "2001:db8:1::1/64"]}]}
        with patch.object(r.state, "read", return_value=snapshot), patch.object(r, "command",
                return_value=SimpleNamespace(returncode=0)) as call:
            self.assertEqual(r.reset_saved_connections(before, after, "default_connection_save", {}), 2)
        targets = [item.args[0][-1] for item in call.call_args_list]
        self.assertEqual(set(targets), {"192.168.1.0/24", "2001:db8:1::/64"})

    def test_saved_connection_flushes_only_managed_dns(self):
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp)
            (run / "dns-45550.pid").write_text("123")
            with patch.object(r, "RUN", run), patch.object(r, "process_id", return_value=123) as pid, \
                    patch.object(r.os, "kill") as kill:
                r.reset_saved_connections({"devices": []}, {"devices": []}, "device_save", {})
            pid.assert_called_once_with(45550)
            kill.assert_called_once_with(123, signal.SIGHUP)

    def test_match_order_lifecycle(self):
        first, _, dns = self.render()
        self.assertLess(first.index("ip daddr @n4_"), first.index("ip daddr @d4_"))
        front = next(iter(dns))
        self.assertIn(f"server=/example.com/127.0.0.1#{r.EXIT_DNS_BASE + 2}", front)
        self.assertNotIn("#45555", front)
        self.assertIn("cache-size=0", front)
        self.assertIn("server=127.0.0.1#45555", next(conf for conf, port in dns.items() if port == r.EXIT_DNS_BASE + 2))
        name = r.list_data(self.cfg["lists"])[0]["key"]
        old = {"chain": {"p_old", "classify"}, "set": {"oldset", "d4_" + name}}
        second, _, _ = self.render(old)
        self.assertIn("delete chain inet blankvpn p_old", second)
        self.assertIn("delete set inet blankvpn oldset", second)
        self.assertNotIn("flush set inet blankvpn d4_" + name, second)

    def test_destination_switch_preserves_learned_addresses(self):
        before = r.list_data(self.cfg["lists"])[0]
        self.cfg["lists"][0]["server"] = "west"
        after = r.list_data(self.cfg["lists"])[0]
        self.assertEqual(before["key"], after["key"])
        old = {"chain": set(), "set": {"d4_" + before["key"]}}
        nft, _, dns = self.render(old)
        self.assertNotIn("flush set inet blankvpn d4_" + after["key"], nft)
        self.assertNotIn("delete set inet blankvpn d4_" + after["key"], nft)
        self.assertIn("server=/example.com/127.0.0.1#", next(iter(dns)))

    def test_upgrade_migrates_exit_specific_learned_set(self):
        group = r.list_data(self.cfg["lists"])[0]
        legacy = r.digest(group["id"] + "\0" + group["server"] + "\0" + "\0".join(group["domains"]))
        old_name = "d4_" + legacy
        old = {"chain": set(), "set": {old_name}}
        response = {"nftables": [{"set": {"name": old_name, "elem": [
            {"elem": "203.0.113.7", "expires": 120000}, "198.51.100.8"]}}]}
        with patch.object(r, "command", return_value=SimpleNamespace(stdout=json.dumps(response))) as command:
            migrated = r.legacy_learned([group], old)
        command.assert_called_once_with(["nft", "-j", "list", "set", "inet", "blankvpn", old_name])
        new_name = "d4_" + group["key"]
        self.assertEqual(migrated[new_name], ["203.0.113.7", "198.51.100.8"])
        nft, _, _ = r.render(self.cfg, self.exits, {"west": 1, "east": 2}, self.devs,
                             r.networks(["192.168.1.0/24"]), old, migrated)
        self.assertLess(nft.index("add element inet blankvpn " + new_name),
                        nft.index("delete set inet blankvpn " + old_name))
        self.assertIn("203.0.113.7, 198.51.100.8", nft)

    def test_reboot_restores_learned_destinations_for_local_and_tailscale(self):
        self.cfg["tailscale_network"] = dict(self.cfg["network"], enabled=True, interfaces=["tailscale0"])
        group = r.list_data(self.cfg["lists"])[0]
        name = "d4_" + group["key"]
        response = {"nftables": [{"set": {"name": name, "elem": [
            {"elem": "142.185.8.140", "expires": 120000},
            {"elem": "10.0.0.1", "expires": 120000}]}}]}
        with tempfile.TemporaryDirectory() as temp, patch.object(r, "ETC", Path(temp)), \
             patch.object(r, "table_objects", return_value={"set": {name}}), \
             patch.object(r, "command", return_value=SimpleNamespace(stdout=json.dumps(response))), \
             patch.object(r.time, "time", return_value=1000):
            r.snapshot_learned()
            self.assertEqual(os.stat(Path(temp) / r.LEARNED_CACHE).st_mode & 0o077, 0)
            cached = json.loads((Path(temp) / r.LEARNED_CACHE).read_text())
            self.assertEqual(cached["sets"][name], [["142.185.8.140", 1120]])
            restored = r.restored_learned([group], {}, now=1001)
            self.assertEqual(restored, {name: [("142.185.8.140", 119)]})
            nft, _, _ = r.render(self.cfg, self.exits, {"west": 1, "east": 2}, self.devs,
                                 r.networks(["192.168.1.0/24"]), {}, restored)
            self.assertIn(f"add element inet blankvpn {name} {{ 142.185.8.140 timeout 119s }}", nft)
            self.assertIn('iifname "br-lan" goto', nft)
            self.assertIn('iifname "tailscale0" goto', nft)
            self.assertEqual(r.restored_learned([group], {}, now=1121), {})
            self.assertEqual(r.restored_learned([group], {"set": {name}}, now=1001), {})
            changed = r.list_data([dict(self.cfg["lists"][0], domains=["other.example"])])[0]
            self.assertEqual(r.restored_learned([changed], {}, now=1001), {})

    def test_scopes_and_bypass(self):
        self.cfg["tailscale_network"] = dict(self.cfg["network"], enabled=False)
        self.cfg["devices"] = [{"interface": "lan", "mac": "12:34:56:78:90:aa", "mode": "off", "bypass": True}]
        p = r.policies(self.cfg, self.devs)
        self.assertEqual([s for s, _ in p], ['iifname "br-lan"'])
        self.cfg["network"]["kill_switch"] = False
        p = r.policies(self.cfg, self.devs)
        self.assertIn("ether saddr", p[0][0])
        self.cfg["network"]["enabled"] = False
        self.cfg["tailscale_network"]["enabled"] = True
        self.assertEqual([s for s, _ in r.policies(self.cfg, self.devs)], ['iifname "tailscale0"'])

    def test_ipv6_guard_ip_only(self):
        self.cfg["network"]["coverage"] = "devices"
        self.cfg["devices"] = [{"interface": "lan", "ip": "192.168.1.22", "mode": "blocked"}]
        p = r.policies(self.cfg, self.devs)
        self.assertEqual(p[-1], ('iifname "br-lan" meta nfproto ipv6', {"mode": "blocked"}))
        nft, _, _ = self.render()
        self.assertIn('ip saddr 192.168.1.22 tcp dport 45950 drop', nft)

    def test_direct_exception_is_paused_by_kill_switch(self):
        self.cfg["lists"].append(dict(self.cfg["lists"][0], id="isp", server="direct"))
        _, _, dns = self.render()
        self.assertNotIn("server=/example.com/127.0.0.1#53\n", next(iter(dns)))
        self.cfg["network"]["kill_switch"] = False
        nft, _, dns = self.render()
        self.assertIn("server=/example.com/127.0.0.1#53\n", next(iter(dns)))
        self.assertRegex(nft, r"ip daddr @n4_[0-9a-f]+ return")

    def test_torrent_mode_keeps_direct_lists_out_of_device_policy(self):
        self.cfg["network"].update(coverage="devices", enabled=True)
        self.cfg["devices"] = [{"interface": "lan", "ip": "192.168.1.206", "mode": "full",
                                "server": "west", "kill_switch": True, "torrent_mode": True}]
        self.cfg["lists"].append({"id": "china", "server": "direct", "enabled": True,
                                  "domains": ["example.cn"], "cidrs": ["14.16.0.0/12"]})
        nft, _, dns = self.render()
        self.assertNotIn("14.16.0.0/12", nft)
        self.assertNotIn("example.cn", "".join(dns))
        self.assertIn("server=10.64.0.1@wg0", "".join(dns))
        self.assertIn('oifname != "wg0" counter drop', nft)
        self.assertIn('meta nfproto ipv6 drop', nft)
        self.assertTrue(any(g["id"] == "china" for g in self.cfg["lists"]))

    def test_missing_tunnel_dns_and_explicit_offline_fallback(self):
        self.cfg["lists"][0]["server"] = "west"
        for value in (None, "", "invalid", "127.0.0.1", "::1", "224.0.0.1"):
            with self.subTest(value=value):
                self.exits["west"]["dns"] = value
                for kill in (False, True):
                    self.cfg["network"]["kill_switch"] = kill
                    _, _, dns = self.render()
                    self.assertEqual(len(dns), 1)
                    front = next(iter(dns))
                    self.assertFalse(any(line.startswith("server=") and not line.startswith("server=/")
                                         for line in front.splitlines()))
                    self.assertIn("server=/example.com/\n", front)
        self.exits["west"]["ready"] = False
        self.cfg["network"]["kill_switch"] = False
        _, _, dns = self.render()
        front = next(iter(dns))
        self.assertIn("\nserver=127.0.0.1#53\n", front)
        self.assertIn("server=/example.com/\n", front)
        for target in ("blocked", "", None):
            self.assertIsNone(r.dns_upstream(target, self.exits, fallback=True))
        self.assertIsNone(r.dns_upstream("east", {"east": {"ready": True, "dns_port": "bad"}}, fallback=True))

    def test_scoped_native_and_proxy_dns(self):
        self.cfg["tailscale_network"] = dict(self.cfg["network"], enabled=True, interfaces=["tailscale0"])
        self.cfg["lists"].append(dict(id="native", domains=["british.tv"], cidrs=[], server="west"))
        nft, _, dns = self.render()
        by_port = {port: conf for conf, port in dns.items()}
        for i, iface in enumerate(("br-lan", "tailscale0")):
            self.assertIn(f'iifname "{iface}" udp dport 53 redirect to :{r.DNS_BASE + i}', nft)
            for slot, domain, target in ((1, "british.tv", "10.64.0.1@wg0"), (2, "example.com", "127.0.0.1#45555")):
                child = r.EXIT_DNS_BASE + slot + i * 256
                self.assertIn(f"server=/{domain}/127.0.0.1#{child}\n", by_port[r.DNS_BASE + i])
                self.assertIn("listen-address=127.0.0.1\n", by_port[child])
                self.assertIn("no-resolv\n", by_port[child])
                self.assertEqual([row for row in by_port[child].splitlines() if row.startswith("server=")],
                                 ["server=" + target])
        self.exits["east"].update(member="different-healthy-member")
        _, _, changed = self.render()
        self.assertNotIn(by_port[r.DNS_BASE], changed)

    def test_bypass_parent_covers_subdomains_only_when_kill_switch_is_off(self):
        self.cfg["lists"].append(dict(id="bypass", server="direct", domains=["example.com"], cidrs=[]))
        self.cfg["lists"][0]["domains"] = ["uk.example.com", "video.test"]
        self.cfg["network"]["kill_switch"] = False
        _, _, dns = self.render()
        conf = next(iter(dns))
        self.assertIn("server=/example.com/127.0.0.1#53", conf)
        self.assertNotIn("uk.example.com", conf)
        self.assertIn("video.test", conf)
        self.cfg["network"]["mode"] = "full"
        _, _, dns = self.render()
        self.assertIn("server=/example.com/127.0.0.1#53", next(iter(dns)))
        self.assertNotIn("video.test", next(iter(dns)))
        self.cfg["network"]["kill_switch"] = True
        _, _, dns = self.render()
        self.assertNotIn("example.com", next(iter(dns)))

    def test_reject_invalid_or_conflicting_input(self):
        self.cfg["lists"].append(dict(self.cfg["lists"][0], id="duplicate", server="west"))
        with self.assertRaisesRegex(ValueError, "Overlapping"):
            self.render()
        self.cfg["lists"][0]["domains"] = ["ok.test\nport=123"]
        with self.assertRaises(ValueError):
            self.render()

    def test_persistent_guard_follows_selectors(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(r, "ETC", Path(directory)):
            self.cfg["network"]["coverage"] = "devices"
            self.cfg["devices"] = [
                {"interface": "lan", "ip": "192.168.1.10", "mode": "full", "kill_switch": False},
                {"interface": "lan", "ip": "192.168.1.11", "mode": "multipath", "kill_switch": False}]
            selectors = r.policies(self.cfg, self.devs)
            self.assertTrue(r.persist_guard(selectors))
            text = (r.ETC / "guard-forward.nft").read_text()
            self.assertIn("192.168.1.10 return", text)
            self.assertIn("192.168.1.11 counter drop", text)
            self.assertFalse(r.persist_guard(selectors))
            self.assertTrue(r.persist_guard([]))
            self.assertFalse((r.ETC / "guard-input.nft").exists())

    def test_slot_stability(self):
        self.assertEqual(r.allocate({"a", "c"}, {"a": 8, "b": 1}), {"a": 8, "c": 2})


if __name__ == "__main__":
    unittest.main()
