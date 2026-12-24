"""Provider profiles must stay private and must never be able to add shell hooks or router-wide routes."""
import base64
from contextlib import nullcontext
import json
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files/usr/lib/blankvpn"))
import providers


PRIV = base64.b64encode(bytes(range(32))).decode()
PUB = base64.b64encode(bytes(reversed(range(32)))).decode()
PROFILE = f"""[Interface]
PrivateKey = {PRIV}
Address = 10.42.0.2/32
DNS = 10.42.0.1
[Peer]
PublicKey = {PUB}
Endpoint = relay.example.com:51820
AllowedIPs = 0.0.0.0/0
"""


class Providers(unittest.TestCase):
    def test_urnetwork_wireguard_is_saved_as_vpn_with_preshared_key(self):
        issued = {"name": "URnetwork Best Available", "config": PROFILE.replace(
            "[Peer]", "[Peer]\nPresharedKey = " + PUB)}
        with patch.object(providers, "_bridge", side_effect=[issued,
                {"privateKey": PRIV, "publicKey": PUB, "presharedKey": PUB,
                 "address": "10.42.0.2/32", "dns": ["10.42.0.1"],
                 "host": "relay.example.com", "port": 51820}]):
            config = {"servers": []}
            result = providers.action(config, "urnetwork_tunnel", {"location": "best"})
        self.assertEqual(config["servers"][0]["kind"], "vpn")
        self.assertEqual(config["servers"][0]["provider"], "urnetwork")
        self.assertEqual(config["servers"][0]["private"]["presharedKey"], PUB)
        self.assertNotIn(PRIV, json.dumps(result))

    def test_urnetwork_api_proxy_is_saved_as_proxy_not_vpn(self):
        import proxies
        endpoint = {"name": "URnetwork · Canada", "host": "secret.proxy.example", "port": 443}
        node = {"id": "ur-example", "name": endpoint["name"], "core": "mihomo",
                "protocol": "https", "host": endpoint["host"], "port": 443, "config": {}}
        with patch.object(providers, "_bridge", return_value=endpoint), \
             patch.object(proxies, "_parse", return_value={"nodes": {"ur-example": node}, "skipped": 0}):
            config = {"servers": []}
            result = providers.action(config, "urnetwork_import", {"id": "proxy-id", "dns_mode": "custom",
                                                                   "dns_custom": "1.1.1.1"})
        self.assertEqual(result["count"], 1)
        self.assertEqual(config["servers"][0]["kind"], "proxy")
        self.assertEqual(config["servers"][0]["protocol"], "https")
        self.assertEqual(config["servers"][0]["dns_mode"], "custom")
        self.assertEqual(config["servers"][0]["dns_custom"], "https://1.1.1.1/dns-query")
        self.assertNotIn(endpoint["host"], json.dumps(result))

    def test_urnetwork_rejects_bad_custom_dns_before_creating_connection(self):
        with patch.object(providers, "_bridge") as bridge, self.assertRaises(ValueError):
            providers.action({"servers": []}, "urnetwork_create", {"dns_mode": "custom",
                                                                     "dns_custom": "http://1.1.1.1/dns-query"})
        bridge.assert_not_called()

    def test_urnetwork_socks5_token_is_passed_to_proxy_parser(self):
        import proxies
        endpoint = {"name": "URnetwork · Canada", "host": "socks.proxy.example", "port": 1080,
                    "protocol": "socks5", "username": "secret-token"}
        node = {"id": "ur-socks", "name": endpoint["name"], "core": "mihomo",
                "protocol": "socks5", "host": endpoint["host"], "port": 1080, "config": {}}
        with patch.object(providers, "_bridge", return_value=endpoint), \
             patch.object(proxies, "_parse", return_value={"nodes": {"ur-socks": node}, "skipped": 0}) as parsed:
            config = {"servers": []}
            providers.action(config, "urnetwork_import", {"id": "proxy-id", "protocol": "socks5"})
        payload = json.loads(parsed.call_args.args[0])
        self.assertEqual((payload["protocol"], payload["username"]), ("socks5", "secret-token"))
        self.assertEqual(config["servers"][0]["protocol"], "socks5")

    def test_new_vpn_probe_retries_within_one_protected_route(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tun-test").touch()
            replies = [SimpleNamespace(returncode=28, stdout=""),
                       SimpleNamespace(returncode=0, stdout="ip=1.1.1.1\n")]
            with patch.object(providers, "SYS", root), patch.object(providers, "RUN", root), \
                 patch.object(providers, "device", return_value="tun-test"), \
                 patch.object(providers, "start"), patch.object(providers, "stop") as stop, \
                 patch.object(providers, "_probe_route", return_value=nullcontext()) as route, \
                 patch.object(providers, "_run", side_effect=replies) as run, \
                 patch.object(providers.time, "sleep"):
                result = providers.test({"type": "openvpn"})
            self.assertEqual(result["ip"], "1.1.1.1")
            self.assertEqual(run.call_count, 2)
            self.assertEqual([call.args[0][call.args[0].index("--max-time") + 1]
                              for call in run.call_args_list], ["3", "12"])
            route.assert_called_once_with("tun-test")
            stop.assert_called_once()

    def test_private_material_is_excluded_from_action_result(self):
        data = {"privateKey": PRIV, "publicKey": PUB, "address": "10.42.0.2/32", "address6": "",
                "dns": ["10.42.0.1"], "port": 51820, "host": "relay.example.com", "keepalive": 0}
        with patch.object(providers, "_bridge", return_value=data):
            config = {}
            result = providers.action(config, "vpn_import", {"type": "wireguard", "name": "Private exit"})
            self.assertEqual(set(result), {"id", "name"})
            self.assertNotIn(PRIV, json.dumps(result))
            stored = config["servers"][0]
            self.assertEqual(stored["private"]["privateKey"], PRIV)
            rendered, addresses, keepalive = providers._wg_config(stored["private"])
            self.assertEqual(str(addresses[0]), "10.42.0.2/32")
            self.assertEqual(keepalive, 0)
            self.assertIn("AllowedIPs = 0.0.0.0/0", rendered)
            self.assertLessEqual(len(providers.device(stored)), 15)
            self.assertEqual(stored["dns"], "10.42.0.1")

    def test_replacement_preserves_policy_id_and_rejects_different_provider(self):
        data = {"dns":["10.2.0.1"],"privateKey":PRIV}
        cfg = {}
        with patch.object(providers, "_bridge", return_value=data):
            first = providers.action(cfg, "vpn_import", {"type":"wireguard","provider":"proton","name":"Free"})
            cfg["servers"][0]["enabled"] = False
            cfg["rule"] = {"server":first["id"]}
            providers.action(cfg, "vpn_import", {"id":first["id"],"type":"wireguard","provider":"proton"})
            with self.assertRaises(ValueError):
                providers.action(cfg, "vpn_import", {"id":first["id"],"type":"wireguard","provider":"other"})
        self.assertEqual(len(cfg["servers"]), 1)
        self.assertEqual(cfg["rule"]["server"], cfg["servers"][0]["id"])
        self.assertEqual(cfg["servers"][0]["name"], "Free")
        self.assertFalse(cfg["servers"][0]["enabled"])

    def test_provider_location_cannot_be_registered_twice(self):
        cfg = {"servers": [{"provider":"mullvad","location":"se-1"}]}
        with patch.object(providers, "_bridge") as upstream:
            with self.assertRaises(ValueError):
                providers.action(cfg,"provider_add",{"provider":"mullvad","server_id":"se-1"})
            upstream.assert_not_called()

    def test_attach_requires_a_vpn_interface(self):
        with patch.object(providers, "_link", return_value={"linkinfo":{"info_kind":"bridge"}}):
            with self.assertRaises(ValueError):
                providers.action({},"vpn_attach",{"name":"router","device":"br-lan","dns":"1.1.1.1"})

    def test_wg_parser_rejects_options_in_untrusted_keys_or_endpoint(self):
        conf = {"privateKey": PRIV, "publicKey": PUB, "host":"vpn.example.org\nListenPort = 53","port":51820}
        with self.assertRaises(ValueError):
            providers._wg_config(conf)
        with self.assertRaises(ValueError):
            providers._key(PRIV + "\n")

    def test_failed_probe_leaves_no_test_rule(self):
        calls = []
        with patch.object(providers, "_run", side_effect=lambda a, **kw: calls.append(a)):
            with self.assertRaises(ValueError):
                with providers._owned_probe_route("wg-test"):
                    raise ValueError()
        self.assertEqual([c[3] for c in calls], ["del", "del", "add", "add", "del", "del"])
        self.assertEqual(calls[2][4:], calls[-1][4:])
        self.assertEqual(calls[3][4:], calls[-2][4:])


@unittest.skipUnless(any(shutil.which(p) for p in ("php8-cli", "php-cli", "php")), "PHP CLI unavailable")
class RealProviderImporter(unittest.TestCase):
    def test_proton_ipv4_and_rejected_hook(self):
        cfg = {}
        req = {"provider":"proton","type":"wireguard","name":"Proton Free",
               "config":PROFILE.replace("AllowedIPs = 0.0.0.0/0", "AllowedIPs = 0.0.0.0/0, ::/0")}
        providers.action(cfg,"vpn_import",req)
        self.assertEqual(cfg["servers"][0]["private"]["privateKey"], PRIV)
        with self.assertRaises(ValueError):
            providers.action(cfg, "vpn_import", {**req,"config":PROFILE.replace("DNS =", "PreUp = false\nDNS =")})
        self.assertEqual(len(cfg["servers"]), 1)

    def test_ovpn_normalization_and_safe_render(self):
        ca = (providers.LIB / "provider/pia-ca.rsa.4096.crt").read_text()
        txt = ("client\nremote test.example.org 1194\nproto udp\ndev tun\n"
               "remote-cert-tls server\nauth-user-pass\ndhcp-option DNS 10.42.0.1\n"
               "redirect-gateway def1\n<ca>\n" + ca + "\n</ca>\n")
        cfg = {}
        req = {"type":"openvpn","config":txt,"username":"u","password":"private password","name":"OVPN"}
        providers.action(cfg,"vpn_import",req)
        with tempfile.TemporaryDirectory() as directory:
            path = providers._openvpn_files(cfg["servers"][0], Path(directory))
            rendered = path.read_text()
            self.assertIn("route-nopull", rendered)
            self.assertNotIn("redirect-gateway", rendered)
            self.assertNotIn("private password", rendered)
            self.assertEqual((path.parent / "auth").stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError):
            providers.action(cfg,"vpn_import",{**req, "config":txt + "up /bin/false\n"})

    def test_ivpn_openvpn_defaults_and_export_directives(self):
        ca = (providers.LIB / "provider/pia-ca.rsa.4096.crt").read_text()
        txt = ("client\nremote test.example.org 1194\nproto udp\ndev tun\n"
               "remote-cert-tls server\nauth-user-pass\n-persist-remote-ip\n"
               "<ca>\n" + ca + "\n</ca>\n")
        cfg = {}
        providers.action(cfg, "vpn_import", {"provider": "ivpn", "type": "openvpn",
                         "config": txt, "username": "i-AbCd-EfGh-IjKl",
                         "password": "anything", "name": "IVPN router"})
        self.assertEqual(cfg["servers"][0]["dns"], "10.0.254.1")
        self.assertEqual(cfg["servers"][0]["private"]["dns"], "10.0.254.1")


if __name__ == "__main__":
    unittest.main()
