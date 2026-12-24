import base64
import copy
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files/usr/lib/blankvpn"))
import proxies
import proxy_runtime
import supervisor


def node(sid):
    return {"id": sid, "name": "Node " + sid, "core": "mihomo", "port": 1080,
            "protocol": "socks5", "host": "192.0.2.8", "config": {"type": "socks5"}}


def entries(*ids):
    return {"nodes": {sid: node(sid) for sid in ids}, "skipped": 0}


class ProxyPort(unittest.TestCase):
    def test_subscription_tunnel_selection_is_saved_separately_from_routing(self):
        settings = {"servers": [dict(node("proxy-a"), kind="proxy")], "subscriptions": []}
        saved = proxies.action(settings, "proxy_subscription_tunnel", {"enabled": True, "id": "proxy-a"})
        self.assertEqual(saved, {"enabled": True, "id": "proxy-a"})
        self.assertEqual(settings["subscription_tunnel"], saved)
        self.assertNotIn("network", settings)
        with self.assertRaises(ValueError):
            proxies.action(settings, "proxy_subscription_tunnel", {"enabled": True, "id": "missing"})
        proxies.action(settings, "proxy_subscription_tunnel", {"enabled": False, "id": "proxy-a"})
        self.assertEqual(settings["subscription_tunnel"], {"enabled": False, "id": ""})

    def test_protected_subscription_dns_rejects_private_answers(self):
        response = json.dumps({"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.1"}]}).encode()
        with patch.object(proxies, "_request", return_value=(200, [], response)) as request, \
             self.assertRaisesRegex(ValueError, "public subscription address"):
            proxies._tunnel_addresses("feed.example.com", {"proxy_port": 31234})
        self.assertEqual(request.call_args.args[:3], ("one.one.one.one", 443, "1.1.1.1"))

    def test_vpn_subscription_route_installs_deny_before_bound_lookup(self):
        commands = []
        def run(command, **kwargs):
            commands.append(command)
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(proxies.state, "RUN", Path(tmp)), \
             patch.object(proxies.subprocess, "run", side_effect=run):
            with proxies._pinned_vpn_route("bvtest0", "203.0.113.8"):
                commands.append(["request"])
        start = commands.index(["ip", "-4", "rule", "add", "pref", "3997", "oif", "bvtest0", "prohibit"])
        request = commands.index(["request"])
        self.assertLess(start, request)
        self.assertTrue(any(c[:4] == ["ip", "-4", "rule", "add"] and "lookup" in c
                            for c in commands[start:request]))
        self.assertTrue(any(c[:4] == ["ip", "-4", "rule", "del"] and "prohibit" in c
                            for c in commands[request:]))

    def test_proxy_test_requires_a_web_response(self):
        replies = [SimpleNamespace(returncode=1, stdout="000"),
                   SimpleNamespace(returncode=1, stdout="000"),
                   SimpleNamespace(returncode=0, stdout="200")]
        with patch.object(proxy_runtime.subprocess, "run", side_effect=replies) as run:
            self.assertIsNotNone(proxy_runtime._verified_https(32000, 3))
        targets = [call.args[0][-1] for call in run.call_args_list]
        self.assertTrue(any("www.baidu.com" in url for url in targets))
        self.assertTrue(all("dns-query" not in url and "/resolve?" not in url for url in targets))

    def test_proxy_dns_probe_requires_matching_answer(self):
        class Socket:
            def __init__(self, answer):
                self.answer = answer
            def __enter__(self):
                return self
            def __exit__(self, *_):
                return False
            def settimeout(self, _):
                pass
            def sendto(self, query, address):
                self.query = query
                self.address = address
            def recvfrom(self, _):
                return self.answer, ("127.0.0.1", 32001)
        good = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        with patch.object(proxy_runtime.os, "urandom", return_value=b"\x12\x34"):
            for answer, expected in ((good, True), (b"\x12\x35" + good[2:], False),
                                     (good[:3] + b"\x83" + good[4:], False)):
                with self.subTest(answer=answer), patch.object(proxy_runtime.socket, "socket",
                                                        return_value=Socket(answer)):
                    self.assertEqual(proxy_runtime._dns_ready(32001), expected)

    def test_proxy_test_marks_one_success_then_failure_unstable(self):
        server = node("flaky")
        running = {"socks_port": 32000, "dns_port": 32001, "started_at": 1}
        with patch.object(proxy_runtime, "status", return_value={"ready": True}), \
             patch.object(proxy_runtime, "_load", return_value=running), \
             patch.object(proxy_runtime, "_dns_ready", return_value=True), \
             patch.object(proxy_runtime, "_verified_https", side_effect=[120, None]) as probe:
            result = proxy_runtime.test(server)
        self.assertIsNone(result["reachable"])
        self.assertIn("Unstable", result["detail"])
        self.assertEqual(probe.call_count, 2)
        with patch.object(proxy_runtime, "status", return_value={"ready": True}), \
             patch.object(proxy_runtime, "_load", return_value=running), \
             patch.object(proxy_runtime, "_dns_ready", return_value=True), \
             patch.object(proxy_runtime, "_verified_https", side_effect=[120, 130]):
            result = proxy_runtime.test(server)
        self.assertTrue(result["reachable"])

    def test_assigned_proxy_test_never_uses_temporary_listener(self):
        server = node("assigned")
        with patch.object(proxy_runtime, "status", return_value={"ready": False}), \
             patch.object(proxy_runtime, "_launch") as launch:
            result = proxy_runtime.test(server, require_active=True)
        self.assertFalse(result["reachable"])
        self.assertIn("assigned proxy tunnel", result["detail"])
        launch.assert_not_called()

    def test_assigned_proxy_test_checks_its_dns_listener(self):
        server = node("assigned")
        with patch.object(proxy_runtime, "status", return_value={"ready": True}), \
             patch.object(proxy_runtime, "_load", return_value={"dns_port": 32001, "socks_port": 32000}), \
             patch.object(proxy_runtime, "_dns_ready", return_value=False), \
             patch.object(proxy_runtime, "_verified_https", return_value=None) as https:
            result = proxy_runtime.test(server, require_active=True)
        self.assertFalse(result["reachable"])
        self.assertIn("DNS and HTTPS both failed", result["detail"])
        https.assert_called_once()

        with patch.object(proxy_runtime, "status", return_value={"ready": True}), \
             patch.object(proxy_runtime, "_load", return_value={"dns_port": 32001, "socks_port": 32000}), \
             patch.object(proxy_runtime, "_dns_ready", return_value=False), \
             patch.object(proxy_runtime, "_verified_https", return_value=42):
            result = proxy_runtime.test(server, require_active=True)
        self.assertFalse(result["reachable"])
        self.assertIn("HTTPS passed", result["detail"])

    def test_proxy_login_uses_assigned_tunnel(self):
        server = dict(node("assigned"), kind="proxy")
        settings = {"servers": [server], "groups": []}
        with patch.object(supervisor, "assignments", return_value={"assigned"}), \
             patch.object(proxy_runtime, "test", return_value={"ok": True}) as test:
            proxies.action(settings, "proxy_test", {"id": "assigned"})
        test.assert_called_once_with(server, require_active=True)

    def test_native_tor_binary_change_restarts_owned_client(self):
        server = {"id": "tor-client", "core": "tor"}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tor"
            path.write_bytes(b"first")
            with patch.object(proxy_runtime, "_bin", return_value=str(path)):
                old = proxy_runtime._fingerprint(server)
                path.write_bytes(b"second version")
                os.utime(path, ns=(2_000_000_000, 2_000_000_000))
                self.assertNotEqual(old, proxy_runtime._fingerprint(server))

    def test_rotation_and_shared_subscriptions(self):
        settings = {"groups": [{"members": ["pinned"]}]}
        proxies._merge(settings, entries("shared", "pinned", "retired"), "feed-a")
        proxies._merge(settings, entries("shared"), "feed-b")
        proxies._merge(settings, entries("new"), "feed-a")
        rows = {s["id"]: s for s in settings["servers"]}
        self.assertEqual(set(rows), {"pinned", "shared", "new"})
        self.assertEqual(rows["pinned"]["sources"], ["manual"])
        self.assertEqual(rows["shared"]["sources"], ["feed-b"])
        rows["shared"]["name"] = "Custom name"
        rows["shared"]["enabled"] = False
        proxies._merge(settings, entries("shared"), "feed-b")
        self.assertEqual(rows["shared"]["name"], "Custom name")
        self.assertFalse(rows["shared"]["enabled"])

    def test_quota_metadata_ignores_duplicate_and_unbounded_values(self):
        quota = "upload=10;download=500;total=1024;download=99;expire=9999999999999999999"
        self.assertEqual(proxies._usage(quota), {"upload": 10, "total": 1024})

    def test_subscription_failure_keeps_previous_state(self):
        settings = {"subscriptions": [dict(id="abc", url="https://example.com/private",
                                           count=2, updated=1, name="Private")]}
        before = copy.deepcopy(settings)
        with patch.object(proxies, "_feed", side_effect=ValueError("failed")), self.assertRaises(ValueError):
            proxies.action(settings, "proxy_refresh", {"id": "abc"})
        self.assertEqual(settings, before)
        self.assertNotIn("url", proxies.public_subscriptions(settings)[0])

    def test_subscription_private_destination_rejected(self):
        for url in ("http://example.com", "https://127.0.0.1/path", "https://[::1]/",
                    "https://admin:pw@example.com/", "https://224.1.1.1/"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                proxies._feed(url)

    def test_core_config_preserves_source_and_selects_only_requested_server(self):
        server = dict(core="xray", config={"protocol": "socks", "settings": {}})
        saved = copy.deepcopy(server)
        native, mihomo = proxy_runtime.configurations(server, [32101, 32102, 32103])
        self.assertEqual(saved, server)
        self.assertEqual(native["inbounds"][0]["listen"], "127.0.0.1")
        self.assertEqual(native["outbounds"][0]["tag"], "selected")
        self.assertEqual(mihomo["rules"], ["MATCH,blankvpn-upstream", "MATCH,REJECT"])
        self.assertEqual(mihomo["proxies"][0]["port"], 32103)
        self.assertEqual(mihomo["dns"]["listen"], "127.0.0.1:32102")
        self.assertEqual(mihomo["dns"]["nameserver"], ["https://9.9.9.9/dns-query#blankvpn-upstream",
                                                       "https://8.8.8.8/dns-query#blankvpn-upstream"])
        for mode, endpoint in (("quad9", "9.9.9.9"), ("google", "8.8.8.8"), ("alibaba", "223.5.5.5")):
            with self.subTest(mode=mode):
                server["dns_mode"] = mode
                self.assertEqual(proxy_runtime.configurations(server, [32101, 32102, 32103])[1]["dns"]["nameserver"],
                                 ["https://%s/dns-query#blankvpn-upstream" % endpoint])
        server["dns_mode"] = "custom"
        server["dns_custom"] = proxy_runtime.custom_dns("1.1.1.1")
        self.assertEqual(proxy_runtime.configurations(server, [32101, 32102, 32103])[1]["dns"]["nameserver"],
                         ["https://1.1.1.1/dns-query#blankvpn-upstream"])
        self.assertFalse(mihomo["tun"]["enable"])
        server["core"] = "sing-box"
        native, _ = proxy_runtime.configurations(server, [32101, 32102, 32103])
        self.assertEqual(native["route"]["final"], "selected")
        self.assertEqual(native["dns"]["servers"][0]["type"], "tls")

    def test_auto_dns_inherits_subscription_or_provider_before_public_fallback(self):
        server = node("provider-dns")
        server["config"]["dns"] = ["10.0.0.53"]
        self.assertEqual(proxy_runtime.dns_nameservers(server), ["tcp://10.0.0.53#blankvpn-upstream"])
        server["auto_dns"] = ["https://dns.example/dns-query", "tls://9.9.9.9"]
        self.assertEqual(proxy_runtime.dns_nameservers(server),
                         ["https://dns.example/dns-query#blankvpn-upstream", "tls://9.9.9.9#blankvpn-upstream"])
        server["dns_mode"] = "alibaba"
        self.assertEqual(proxy_runtime.dns_nameservers(server), ["https://223.5.5.5/dns-query#blankvpn-upstream"])
        server["dns_mode"] = "auto"
        server["auto_dns"] = ["http://bad.example/dns-query", "udp://1.1.1.1"]
        del server["config"]["dns"]
        self.assertEqual(proxy_runtime.dns_nameservers(server),
                         ["https://9.9.9.9/dns-query#blankvpn-upstream", "https://8.8.8.8/dns-query#blankvpn-upstream"])

    def test_subscription_dns_survives_refresh_and_clears_with_its_source(self):
        settings = {"servers": [], "subscriptions": []}
        parsed = entries("proxy-a")
        parsed["nodes"]["proxy-a"]["autoDns"] = ["tcp://223.5.5.5"]
        proxies._merge(settings, parsed, "feed-a")
        self.assertEqual(settings["servers"][0]["auto_dns"], ["tcp://223.5.5.5"])
        proxies._merge(settings, entries("proxy-a"), "feed-a")
        self.assertNotIn("auto_dns", settings["servers"][0])
        proxies._merge(settings, parsed, "feed-a")
        proxies._merge(settings, entries("proxy-a"), "feed-b")
        self.assertEqual(settings["servers"][0]["auto_dns"], ["tcp://223.5.5.5"])
        proxies._merge(settings, {"nodes": {}, "skipped": 0}, "feed-a")
        self.assertNotIn("auto_dns", settings["servers"][0])

    def test_proxy_dns_selection_validates_custom_urls_and_preserves_other_settings(self):
        settings = {"servers": [dict(node("selected"), kind="proxy", enabled=True)]}
        before = settings["servers"][0]["config"].copy()
        proxies.action(settings, "proxy_dns", {"id": "selected", "mode": "custom", "custom": "1.1.1.1"})
        self.assertEqual(settings["servers"][0]["dns_custom"], "https://1.1.1.1/dns-query")
        self.assertEqual(proxy_runtime.custom_dns("https://dns.google/dns-query"),
                         "https://dns.google/dns-query")
        self.assertEqual(settings["servers"][0]["config"], before)
        proxies.action(settings, "proxy_dns", {"id": "selected", "mode": "quad9"})
        self.assertEqual(settings["servers"][0]["dns_mode"], "quad9")
        for bad in ("http://1.1.1.1/dns-query", "https://user:pass@dns.example/dns-query",
                    "https://dns.example/dns-query#DIRECT", "https://dns.example/dns-query?token=secret",
                    "https://dns.example", "https://dns.example/dns-query\n#DIRECT"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                proxy_runtime.custom_dns(bad)
        with self.assertRaises(ValueError):
            proxies.action(settings, "proxy_dns", {"id": "selected", "mode": "unknown"})
        with self.assertRaises(ValueError):
            proxies.action(settings, "proxy_dns", {"id": "missing", "mode": "auto"})

    def test_background_refresh_is_deduplicated(self):
        import state
        import transport
        with tempfile.TemporaryDirectory() as tmp, patch.object(state, "RUN", Path(tmp)), \
             patch.object(transport, "RUN", Path(tmp)), patch.object(state, "load", return_value={
                 "subscriptions": [{"id": "abc", "updated": int(time.time()) - 86400, "auto_refresh": True}]
             }), patch.object(proxies, "_boot_time", return_value=0):
            state.save(Path(tmp) / "runtime.json", {"enabled": False})
            proxies.queue_due()
            proxies.queue_due()
            files = list((Path(tmp) / "jobs").glob("*.queued"))
            self.assertEqual(len(files), 1)
            self.assertEqual(json.loads(files[0].read_text()), {"name": "proxy_refresh_due", "args": {"id": "abc"}})
            files[0].unlink()
            proxies.queue_due()
            self.assertFalse(list((Path(tmp) / "jobs").glob("*.queued")))

    def test_boot_refresh_waits_for_restored_routing_and_includes_manual_feeds(self):
        import state
        import transport
        now = int(time.time())
        cfg = {"enabled": True, "revision": "saved", "subscriptions": [
            {"id": "manual", "url": "https://example.com/feed", "updated": now - 3600, "auto_refresh": False}]}
        with tempfile.TemporaryDirectory() as tmp, patch.object(state, "RUN", Path(tmp)), \
             patch.object(transport, "RUN", Path(tmp)), patch.object(state, "load", return_value=cfg), \
             patch.object(proxies, "_boot_time", return_value=now - 1800), \
             patch.object(proxies, "_feed", return_value=("profile", {})), \
             patch.object(proxies, "_parse", return_value=entries("fresh")), \
             patch("routing.intact", return_value=False):
            # The worker starts independently of the supervisor; no feed may run
            # until the saved policy has been restored on this boot.
            proxies.queue_due()
            self.assertFalse(list((Path(tmp) / "jobs").glob("*.queued")))
            state.save(Path(tmp) / "runtime.json", {"enabled": True, "revision": "saved"})
            proxies.queue_due()
            self.assertFalse(list((Path(tmp) / "jobs").glob("*.queued")))
            with patch("routing.intact", return_value=True):
                proxies.queue_due()
                files = list((Path(tmp) / "jobs").glob("*.queued"))
                self.assertEqual(len(files), 1)
                self.assertEqual(json.loads(files[0].read_text())["args"], {"id": "manual"})
                proxies.action(cfg, "proxy_refresh_due", {"id": "manual"})
                files[0].unlink()
                proxies.queue_due()
                self.assertFalse(list((Path(tmp) / "jobs").glob("*.queued")))
            self.assertIn("fresh", {row["id"] for row in cfg["servers"]})

    def test_tor_rejects_invalid_public_options(self):
        for args in ({"lan_socks": "yes"}, {"country": "us\nSocksPort 8888"}, {"enabled": "yes"}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                proxies.action({}, "proxy_tor", args)

    def test_tor_is_idempotent(self):
        s = {"servers": []}
        with patch.object(proxies.tor_client, "lan", return_value=("192.0.2.1", "192.0.2.0/24")), \
             patch.object(proxies.tor_access, "preflight"):
            for _ in range(2):
                proxies.action(s, "proxy_tor", {"name": "My Tor exit"})
            proxies.action(s, "proxy_tor", {"name": "My Tor exit", "enabled": False})
            self.assertFalse(s["servers"][0]["enabled"])
            self.assertFalse(s["servers"][0]["lan_socks"])
            proxies.action(s, "proxy_tor", {"name": "My Tor exit", "enabled": True})
        self.assertEqual(len(s["servers"]), 1)
        self.assertEqual(s["servers"][0]["core"], "tor")
        self.assertTrue(s["servers"][0]["enabled"])
        self.assertTrue(s["servers"][0]["lan_socks"])

    def test_tor_cannot_disable_an_assigned_exit(self):
        sid = proxies.hashlib.sha256(b"blankvpn:tor").hexdigest()
        settings = {"servers": [{"id": sid, "kind": "tor", "enabled": True}],
                    "network": {"server": sid}, "tailscale_network": {}, "devices": [], "lists": []}
        with self.assertRaisesRegex(ValueError, "routing rules"):
            proxies.action(settings, "proxy_tor", {"enabled": False})
        self.assertTrue(settings["servers"][0]["enabled"])


@unittest.skipUnless(any(shutil.which(p) for p in ("php8-cli", "php-cli", "php")), "PHP CLI required")
class SourceParser(unittest.TestCase):
    def test_large_import_and_privacy(self):
        links = ["socks5://user:secret@192.0.2.1:%d#Server-%d" % (10000 + i, i) for i in range(1250)]
        s = {}
        result = proxies.action(s, "proxy_import", {"text": base64.b64encode("\n".join(links).encode()).decode()})
        self.assertEqual(result, {"count": 1250, "skipped": 0})
        self.assertEqual(s["servers"][51]["config"]["password"], "secret")

    def test_yaml_json_and_manual(self):
        s = {}
        proxies.action(s, "proxy_import", {"text": "proxies:\n - {name: Example, type: socks5, tls: false, server: 192.0.2.1, port: 1080}"})
        proxies.action(s, "proxy_manual", {"name": "manual", "protocol": "socks5", "host": "192.0.2.1", "port": 1080})
        self.assertEqual(len(s["servers"]), 1)
        unsafe = {"name": "untrusted", "type": "trojan", "server": "proxy.example.com", "port": 443,
                  "password": "not-used", "skip-cert-verify": True}
        with self.assertRaises(ValueError):
            proxies.action(s, "proxy_import", {"text": json.dumps(unsafe)})


if __name__ == "__main__":
    unittest.main()
