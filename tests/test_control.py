import json
import base64
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"files/usr/lib/blankvpn"))
import control
import state
import supervisor
import transport

class ControlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for name in ("RUN","ETC"):
            patch = mock.patch.object(state,name,Path(self.tmp.name)/name)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(transport,"RUN",state.RUN)
        patch.start()
        self.addCleanup(patch.stop)

    def test_scope_independence_and_restore_all_lists(self):
        cfg = state.defaults()
        control.edit(cfg,"network_save",{"scope":"tailscale","enabled":True})
        self.assertTrue(cfg["enabled"])
        self.assertFalse(cfg["network"]["enabled"])
        control.edit(cfg,"network_save",{"enabled":True,"list_ids":["one"]})
        control.edit(cfg,"network_save",{"list_ids":None})
        control.validate(cfg)
        self.assertNotIn("list_ids",cfg["network"])
        control.edit(cfg,"network_save",{"scope":"tailscale","enabled":False})
        self.assertTrue(cfg["enabled"])
        control.edit(cfg,"disable",{})
        self.assertFalse(any(cfg[k]["enabled"] for k in ("network","tailscale_network")))

    def test_default_connection_is_durable_and_validated(self):
        cfg = state.defaults()
        cfg["servers"] = [{"id": "s", "kind": "vpn", "name": "Saved"}]
        control.edit(cfg, "default_connection_save", {"mode": "full", "server": "s", "kill_switch": True})
        control.validate(cfg)
        state.save(state.ETC / "config.json", cfg)
        self.assertEqual(state.load()["default_connection"]["server"], "s")
        self.assertEqual(control.public(fast=True)["default_connection"]["mode"], "full")
        control.edit(cfg, "default_connection_save", {"mode": "multipath"})
        state.save(state.ETC / "config.json", cfg)
        self.assertEqual(state.load()["default_connection"]["mode"], "multipath")
        self.assertEqual(control.public(fast=True)["default_connection"]["mode"], "multipath")
        control.edit(cfg, "default_connection_save", {"mode": "off"})
        self.assertEqual(cfg["default_connection"]["server"], "")
        self.assertFalse(cfg["default_connection"]["kill_switch"])

    def test_named_device_inherits_default_connection(self):
        cfg = state.defaults()
        cfg["default_connection"] = {"mode": "multipath", "server": "", "kill_switch": False}
        control.edit(cfg, "device_save", {"interface": "lan", "ip": "192.168.1.44",
                                           "mac": "02:00:00:00:00:44", "name": "Deeper Air",
                                           "mode": "inherit", "server": "stale", "kill_switch": True})
        control.validate(cfg)
        saved = cfg["devices"][0]
        self.assertEqual(saved["mode"], "inherit")
        self.assertEqual(saved["server"], "")
        self.assertFalse(saved["kill_switch"])
        state.save(state.ETC / "config.json", cfg)
        self.assertEqual(state.load()["devices"][0]["name"], "Deeper Air")
        self.assertEqual(state.load()["default_connection"]["mode"], "multipath")

    def test_torrent_mode_requires_full_tunnel_and_survives_save(self):
        cfg = state.defaults()
        cfg["servers"] = [{"id": "s", "kind": "vpn", "name": "Saved"}]
        control.edit(cfg, "device_save", {"interface": "lan", "ip": "192.168.1.206",
                                           "mode": "full", "server": "s", "torrent_mode": True})
        control.validate(cfg)
        self.assertTrue(cfg["devices"][0]["kill_switch"])
        state.save(state.ETC / "config.json", cfg)
        self.assertTrue(state.load()["devices"][0]["torrent_mode"])
        cfg["devices"][0]["mode"] = "multipath"
        with self.assertRaisesRegex(ValueError, "Torrent Mode"):
            control.validate(cfg)

    def test_private_config_and_no_public_credentials(self):
        c = state.defaults()
        c["servers"] = [dict(id="s1",name="Example",kind="vpn",private={"password":"never_return"},
                             config={"url":"never_return"})]
        state.save(state.ETC/"config.json",c)
        self.assertEqual((state.ETC/"config.json").stat().st_mode & 0o777,0o600)
        self.assertNotIn("never_return", json.dumps(control.public(fast=True)))

    def test_public_https_proxy_label_preserves_private_config(self):
        saved = {"id": "ur", "name": "URnetwork · Test", "kind": "proxy", "protocol": "http",
                 "host": "token.proxy.example", "config": {"type": "http", "tls": True}}
        shown = control.public_server(saved)
        self.assertEqual(shown["protocol"], "https")
        self.assertNotIn("config", shown)
        self.assertEqual(saved["protocol"], "http")
        saved["host"] = "token.by-us-edge.bringyour.com"
        public = control.public_server(saved)
        self.assertEqual(public["provider"], "urnetwork")
        self.assertNotIn("token.by-us-edge", json.dumps(public))

    def test_upgrade_first_rpc_ignores_previous_dashboard_snapshot(self):
        # An RPC may arrive before either new procd discovery or a settings save.
        legacy = {"ok": True, "version": "0.1.0", "lists": []}
        state.save(state.RUN / "public.json", legacy)
        state.save(state.RUN / "public-0.1.0.json", legacy)
        cfg = state.defaults()
        cfg["servers"] = [{"id": str(n), "name": "saved VPN " + str(n), "kind": "vpn"} for n in range(480)]
        state.save(state.ETC / "config.json", cfg)

        def read_reply(reply):
            token = reply["token"]
            body = bytearray()
            while True:
                body.extend(base64.b64decode(reply["data"]))
                if reply["next"] == -1:
                    return json.loads(body)
                reply = transport.rpc("read_part", {"token": token, "offset": reply["next"]})

        reply = transport.rpc("status", {})
        self.assertGreater(reply["next"], 0)
        result = read_reply(reply)
        self.assertEqual(result["version"], state.VERSION)
        self.assertTrue(any(row.get("managed") and row["name"] == "China Rules" for row in result["lists"]))
        self.assertFalse((state.RUN / state.PUBLIC_STATUS).exists())
        state.save(state.RUN / state.PUBLIC_STATUS, dict(result, cached=True))
        cached = transport.rpc("status", {})
        (state.RUN / state.PUBLIC_STATUS).unlink()
        self.assertTrue(read_reply(cached)["cached"])

    def test_disabled_scope_never_starts_catalogue(self):
        c = state.defaults()
        c["servers"] = [{"id":str(i),"kind":"proxy"} for i in range(1500)]
        c["devices"] = [{"interface":"lan","mode":"full","enabled":True,"server":"1412"}]
        self.assertFalse(supervisor.assignments(c))
        control.edit(c,"network_save",{"enabled":True})
        self.assertEqual(supervisor.assignments(c),{"1412"})

    def test_referenced_exits_cannot_be_deleted(self):
        c = state.defaults()
        c["servers"]=[{"id":"s","kind":"vpn"}]
        control.edit(c,"group_save",{"name":"preferred","servers":["s"]})
        control.edit(c,"server_delete",{"id":"s"})
        with self.assertRaisesRegex(ValueError,"Group"):
            control.validate(c)

    def test_chunked_upload_and_separate_public_namespace(self):
        buf = json.dumps({"name":"proxy_import","args":{"text":"a"*25789}}).encode()
        token = ""
        for n in range(0,len(buf),transport.CHUNK):
            ack = transport.rpc("action",{"name":"_upload","args":{"token":token,"offset":n,
                        "data":base64.b64encode(buf[n:n+transport.CHUNK]).decode()}})
            token = ack["token"]
        transport.rpc("action",{"name":"_submit","args":{"token":token}})
        self.assertEqual(transport.path(token,"queued").read_bytes(),buf)
        with self.assertRaises(FileNotFoundError):
            transport.rpc("read_part",{"token":token,"offset":0})
        with self.assertRaises(ValueError):
            transport.part(transport.path(token,"queued"),-1)

    def test_guard_precedes_tunnel_start(self):
        c = state.defaults()
        control.edit(c,"network_save",{"enabled":True,"coverage":"whole","mode":"full","server":"s"})
        c["servers"] = [{"id":"s","name":"Test","enabled":True,"kind":"vpn"}]
        seen = []
        with mock.patch.object(supervisor.providers,"status",return_value={"ready":False}), \
                mock.patch.object(supervisor.providers,"start",side_effect=lambda s: seen.append("start") or {"ready":True,"device":"bvtest"}), \
                mock.patch.object(supervisor.routing,"apply",side_effect=lambda c,e:seen.append(e["s"]["ready"])):
            result = supervisor.reconcile(c,True)
        self.assertEqual(seen,[False,"start",True])
        self.assertTrue(result["exits"]["s"]["ready"])
