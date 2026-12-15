from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files/usr/lib/blankvpn"))
import proxy_runtime
import tor_access
import tor_client


class TorAccess(unittest.TestCase):
    def test_socks_listener_requires_a_valid_socks5_greeting(self):
        connection = MagicMock()
        connection.__enter__.return_value = connection
        connection.recv.side_effect = [b"\x05", b"\x00"]
        with patch.object(tor_client.socket, "create_connection", return_value=connection):
            self.assertTrue(tor_client.socks_ready())
        connection.sendall.assert_called_once_with(b"\x05\x01\x00")
        connection.recv.side_effect = [b"\x05\xff"]
        with patch.object(tor_client.socket, "create_connection", return_value=connection):
            self.assertFalse(tor_client.socks_ready())

    def test_serve_plan_never_claims_a_conflicting_or_public_port(self):
        owned = {"TCP": {"19050": {"TCPForward": "127.0.0.1:45950"}}}
        foreign = {"TCP": {"19050": {"TCPForward": "127.0.0.1:8080"}}}
        self.assertEqual(tor_access.plan({}, True), "on")
        self.assertEqual(tor_access.plan(owned, True), "none")
        self.assertEqual(tor_access.plan(owned, False), "off")
        self.assertEqual(tor_access.plan(foreign, True), "conflict")
        self.assertEqual(tor_access.plan(foreign, False), "none")
        self.assertEqual(tor_access.plan({**owned, "AllowFunnel": {"19050": True}}, True), "public")

    def test_reconcile_changes_only_its_owned_tailnet_forward(self):
        owned = {"TCP": {"19050": {"TCPForward": "127.0.0.1:45950"}}}
        with patch.object(tor_access.shutil, "which", return_value="/usr/bin/tailscale"), \
             patch.object(tor_access, "_serve", return_value=owned), \
             patch.object(tor_access, "_command", return_value="") as command:
            tor_access.reconcile(False)
        command.assert_called_once_with("/usr/bin/tailscale", "serve", "--tcp=19050", "off", timeout=10)
        with patch.object(tor_access.shutil, "which", return_value="/usr/bin/tailscale"), \
             patch.object(tor_access, "_serve", return_value={"TCP": {"19050": {"TCPForward": "127.0.0.1:8080"}}}), \
             patch.object(tor_access, "_command") as command:
            tor_access.reconcile(False)
        command.assert_not_called()
        with patch.object(tor_access.shutil, "which", return_value="/usr/bin/tailscale"), \
             patch.object(tor_access, "_serve", return_value={}), \
             patch.object(tor_access, "status", return_value={"host": "100.101.102.103"}), \
             patch.object(tor_access, "_command", return_value="") as command:
            tor_access.reconcile(True)
        command.assert_called_once_with("/usr/bin/tailscale", "serve", "--bg", "--tcp=19050",
                                        "tcp://127.0.0.1:45950", timeout=10)

    def test_funnel_is_rejected_before_enabling(self):
        serve = {"AllowFunnel": {"19050": True}}
        with patch.object(tor_access.shutil, "which", return_value="/usr/bin/tailscale"), \
             patch.object(tor_access, "_serve", return_value=serve):
            with self.assertRaisesRegex(ValueError, "Funnel"):
                tor_access.preflight()


class ProxyColdStart(unittest.TestCase):
    def test_new_listeners_retry_but_established_live_exit_does_not(self):
        row = {"id": "proxy", "kind": "proxy", "core": "mihomo"}
        with tempfile.TemporaryDirectory() as tmp, patch.object(proxy_runtime, "BASE", Path(tmp)), \
             patch.object(proxy_runtime, "status", return_value={"ready": False}), \
             patch.object(proxy_runtime, "_launch", return_value={"socks_port": 12345}), \
             patch.object(proxy_runtime, "_clean"), \
             patch.object(proxy_runtime, "_dns_ready", return_value=True), \
             patch.object(proxy_runtime, "_verified_https", side_effect=[None, 42]) as probe, \
             patch.object(proxy_runtime.time, "sleep"):
            result = proxy_runtime.test(row)
        self.assertTrue(result["reachable"])
        self.assertEqual([item.args[1] for item in probe.call_args_list], [3, 20])
        with patch.object(proxy_runtime, "status", return_value={"ready": True}), \
             patch.object(proxy_runtime, "_load", return_value={"socks_port": 12345, "started_at": proxy_runtime.time.time()}), \
             patch.object(proxy_runtime, "_dns_ready", return_value=True), \
             patch.object(proxy_runtime, "_verified_https", side_effect=[None, 42]) as probe, \
             patch.object(proxy_runtime.time, "sleep"):
            result = proxy_runtime.test(row)
        self.assertTrue(result["reachable"])
        self.assertEqual([item.args[1] for item in probe.call_args_list], [3, 20])
        with patch.object(proxy_runtime, "status", return_value={"ready": True}), \
             patch.object(proxy_runtime, "_load", return_value={"socks_port": 12345}), \
             patch.object(proxy_runtime, "_dns_ready", return_value=True), \
             patch.object(proxy_runtime, "_verified_https", return_value=None) as probe:
            result = proxy_runtime.test(row)
        self.assertFalse(result["reachable"])
        probe.assert_called_once_with(12345, 20)


if __name__ == "__main__":
    unittest.main()
