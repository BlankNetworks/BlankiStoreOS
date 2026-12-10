import hashlib
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest
import subprocess
from unittest.mock import patch
from urllib.error import URLError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "files/usr/lib/blankvpn"))
import updater

spec = importlib.util.spec_from_file_location("build_ipk", ROOT / "scripts/package.py")
build_ipk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_ipk)


class UpdateTest(unittest.TestCase):
    def test_opkg_status_read_retries_a_busy_database(self):
        busy = subprocess.CompletedProcess([], 255, '', 'database locked')
        ready = subprocess.CompletedProcess([], 0,
            'Package: luci-app-blankvpn\nVersion: 0.2.0-38\nStatus: install user installed\n', '')
        with patch.object(updater, '_run', side_effect=[busy, ready]) as command, \
             patch.object(updater.time, 'sleep') as pause:
            self.assertEqual(updater._installed('opkg', 'luci-app-blankvpn'), '0.2.0-38')
        self.assertEqual(command.call_count, 2)
        pause.assert_called_once()

    def test_opkg_uses_firmware_abi_when_arch_list_omits_it(self):
        metadata = "DISTRIB_RELEASE='24.10.4'\nDISTRIB_ARCH='aarch64_cortex-a72'\n"
        incomplete = subprocess.CompletedProcess([], 0, "arch all 1\narch aarch64_generic 10\n", "")
        with patch.object(Path, "read_text", return_value=metadata), \
             patch.object(updater, "_run", return_value=incomplete):
            self.assertEqual(updater._platform(), ("24.10", "aarch64_cortex-a72", "opkg"))

    def test_opkg_architecture_read_retries_after_first_boot_lock(self):
        metadata = "DISTRIB_RELEASE='24.10.4'\nDISTRIB_ARCH='aarch64_cortex-a72'\n"
        locked = subprocess.CompletedProcess([], 255, "", "database locked")
        ready = subprocess.CompletedProcess([], 0, "arch all 1\narch aarch64_cortex-a72 20\n", "")
        with patch.object(Path, "read_text", return_value=metadata), \
             patch.object(updater, "_run", side_effect=[locked, ready]) as command, \
             patch.object(updater.time, "sleep") as pause:
            self.assertEqual(updater._platform(), ("24.10", "aarch64_cortex-a72", "opkg"))
        self.assertEqual(command.call_count, 2)
        pause.assert_called_once_with(.25)

    def test_uses_firmware_abi_when_apk_prints_only_cpu_family(self):
        metadata = "DISTRIB_RELEASE='25.12.6'\nDISTRIB_ARCH='aarch64_generic'\n"
        generic_cpu = subprocess.CompletedProcess([], 0, "aarch64\n", "")
        with patch.object(Path,"read_text",return_value=metadata), patch.object(updater,"_run",return_value=generic_cpu):
            self.assertEqual(updater._platform(), ("25.12","aarch64_generic","apk"))

    def test_pi4_selects_native_abi_for_both_package_managers(self):
        arch = "aarch64_cortex-a72"
        self.assertEqual(build_ipk.ARCHITECTURES[arch], "arm64")
        for release, manager, output in [
            ("25.12.6", "apk", "aarch64\n"),
            ("24.10.4", "opkg", f"arch all 1\narch aarch64_generic 10\narch {arch} 20\n"),
        ]:
            with self.subTest(manager=manager):
                metadata = f"DISTRIB_RELEASE='{release}'\nDISTRIB_ARCH='{arch}'\n"
                with patch.object(Path, "read_text", return_value=metadata), \
                     patch.object(updater, "_run", return_value=subprocess.CompletedProcess([], 0, output)):
                    self.assertEqual(updater._platform(), (release.rsplit(".", 1)[0], arch, manager))

    def test_pi5_selects_native_abi_for_both_package_managers(self):
        arch = "aarch64_cortex-a76"
        self.assertEqual(build_ipk.ARCHITECTURES[arch], "arm64")
        for release, manager, output in [
            ("25.12.6", "apk", "aarch64\n"),
            ("24.10.4", "opkg", f"arch all 1\narch {arch} 20\n"),
        ]:
            with self.subTest(manager=manager):
                metadata = f"DISTRIB_RELEASE='{release}'\nDISTRIB_ARCH='{arch}'\n"
                with patch.object(Path, "read_text", return_value=metadata), \
                     patch.object(updater, "_run", return_value=subprocess.CompletedProcess([], 0, output)):
                    self.assertEqual(updater._platform(), (release.rsplit(".", 1)[0], arch, manager))

    def plan(self, app, core, new="0.1.1-1"):
        manager, arch = "apk", "aarch64_generic"
        assets = {updater._filename(p, new, manager, arch): {"size": 80} for p in (updater.APP, updater.CORES)}
        with patch.object(updater, "_platform", return_value=("25.12", arch, manager)), \
             patch.object(updater, "_latest", return_value=(new, assets)), \
             patch.object(updater, "_installed", side_effect=lambda m, p: app if p == updater.APP else core):
            return updater._plan()

    def test_never_reinstalls_same_or_downgrades(self):
        plan, items = self.plan("0.1.1-r1","0.1.1-r1")
        self.assertFalse(plan["available"])
        self.assertEqual(items, [])
        plan, items = self.plan("0.1.2-r1","0.1.0-r1")
        self.assertFalse(plan["available"])

    def test_install_only_older_component(self):
        plan, items = self.plan("0.1.0-r1","0.1.1-r1")
        self.assertTrue(plan["available"])
        self.assertEqual(items[0][:2], (updater.APP, "luci-app-blankvpn-0.1.1-r1.noarch.apk"))
        self.assertEqual(len(items), 1)

    def test_pinned_download_source(self):
        body = b'{"tag_name":"v0.1.1-1","assets":[{"name":"SHA256SUMS","browser_download_url":"https://example.org/SHA256SUMS"}]}'
        with patch.object(updater, "_small", return_value=body):
            with self.assertRaises(ValueError):
                updater._latest()

    def test_dns_failure_uses_verified_https_fallback(self):
        class BrokenResolver:
            def open(self, *args, **kwargs):
                raise URLError("DNS unavailable")
        with patch.object(updater, "build_opener", return_value=BrokenResolver()), \
             patch.object(updater, "_doh_open", return_value=io.BytesIO(b"release")) as fallback:
            with updater._open(updater.API, 100) as response:
                self.assertEqual(response.read(), b"release")
        fallback.assert_called_once_with(updater.API, 100)

    def test_dns_fallback_checks_each_redirect_host(self):
        def redirect(command, **kwargs):
            Path(command[command.index("--dump-header") + 1]).write_text(
                "HTTP/2 302\r\nlocation: https://example.net/package.apk\r\n")
            return subprocess.CompletedProcess(command, 0, "302", "")
        with patch.object(updater.subprocess, "run", side_effect=redirect):
            with self.assertRaisesRegex(ValueError, "unexpected host"):
                with updater._doh_open("https://github.com/release.apk", 100):
                    pass

    def test_dns_fallback_follows_approved_release_asset(self):
        seen = []
        def fetch(command, **kwargs):
            seen.append(command)
            header = Path(command[command.index("--dump-header") + 1])
            body = Path(command[command.index("--output") + 1])
            if len(seen) == 1:
                header.write_text("HTTP/2 302\r\nlocation: https://release-assets.githubusercontent.com/package\r\n")
                return subprocess.CompletedProcess(command, 0, "302", "")
            body.write_bytes(b"package")
            return subprocess.CompletedProcess(command, 0, "200", "")
        with patch.object(updater.subprocess, "run", side_effect=fetch):
            with updater._doh_open("https://github.com/release.apk", 100) as response:
                self.assertEqual(response.read(), b"package")
        self.assertEqual(len(seen), 2)
        self.assertIn("--doh-url", seen[0])
        self.assertEqual(seen[1][-1], "https://release-assets.githubusercontent.com/package")

    def test_dns_fallback_retries_transient_download_failure(self):
        attempts = []
        def fetch(command, **kwargs):
            attempts.append(command)
            if len(attempts) == 1:
                return subprocess.CompletedProcess(command, 56, "", "temporary transport failure")
            Path(command[command.index("--output") + 1]).write_bytes(b"release")
            return subprocess.CompletedProcess(command, 0, "200", "")
        with patch.object(updater.subprocess, "run", side_effect=fetch), \
             patch.object(updater.time, "sleep"):
            with updater._doh_open("https://github.com/release.apk", 100) as response:
                self.assertEqual(response.read(), b"release")
        self.assertEqual(len(attempts), 2)

    def test_manifest_and_asset_hash(self):
        expected = hashlib.sha256(b"original").hexdigest()
        with patch.object(updater, "_small", return_value=(expected + "  a.ipk\n").encode()):
            self.assertEqual(updater._checksums("0.1.1-1", ["a.ipk"]), {"a.ipk":expected})
            with self.assertRaises(ValueError):
                updater._checksums("0.1.1-1", ["b.ipk"])
        with tempfile.TemporaryDirectory() as tmp, patch.object(updater, "_open", return_value=io.BytesIO(b"corrupt!")):
            with self.assertRaises(ValueError):
                updater._download({"size":8, "browser_download_url":"unused"},Path(tmp)/"a.ipk", expected)

    def test_real_ipk_size_and_version_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = build_ipk.write_ipk(Path(tmp), "blankvpn-cores", "x86_64", [("usr/bin/sample", b"abc", 0o755)], [], "sample")
            self.assertEqual(updater._metadata(path, "opkg"),
                             ("blankvpn-cores",build_ipk.VERSION,"x86_64",3))

    def test_verified_package_is_preflighted_then_upgraded(self):
        # A local IPK represents the next release. Exercise metadata, disk,
        # digest and installed-version verification without a router install.
        version = build_ipk.VERSION
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            package = build_ipk.write_ipk(directory, updater.APP, "all",
                                          [("usr/lib/example", b"data", 0o644)], [], "sample")
            asset = {"size":package.stat().st_size,"browser_download_url":"test"}
            key = hashlib.sha256(package.read_bytes()).hexdigest()
            have = {updater.CORES:version, updater.APP:"0.0.0-1"}
            calls = []

            def manager(args, *unused, **kwargs):
                calls.append(args)
                if args[:2] == ["opkg", "install"]:
                    have[updater.APP] = version
                return subprocess.CompletedProcess(args, 0)

            plan = {"version":version,"available":True,"manager":"opkg","arch":"x86_64"}
            with patch.object(updater, "ROOT", directory / "update"), \
                 patch.object(updater, "_plan", return_value=(plan,[(updater.APP,package.name,asset)])), \
                 patch.object(updater, "_installed", side_effect=lambda m,n: have[n]), \
                 patch.object(updater, "_small", return_value=(key + "  " + package.name + "\n").encode()), \
                 patch.object(updater, "_open", side_effect=lambda url, maximum=None: package.open("rb")), \
                 patch.object(updater, "_run", side_effect=manager), \
                 patch.object(updater.subprocess, "run", side_effect=manager):
                self.assertEqual(updater._upgrade(version)["stage"], "complete")
            self.assertEqual([cmd[:2] for cmd in calls], [["opkg","--noaction"],["opkg","install"]])

    def test_backend_does_not_accept_a_target_url(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(updater, "ROOT", Path(tmp)), \
             patch.object(updater, "_plan", return_value=({"version":"0.1.1-1","available":True}, [])), \
             patch.object(updater, "_run") as invoke:
            with self.assertRaises(ValueError):
                updater.action({}, "update_install", {"version":"https://example.net/object"})
            invoke.assert_not_called()

    def test_busy_updater_exposes_progress_without_rescheduling(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(updater,"ROOT",Path(tmp)):
            updater._write("installing", "Applying packages", version="0.1.1-1")
            with patch.object(updater, "_plan") as plan:
                with self.assertRaises(ValueError):
                    updater.action({}, "update_install", {"version":"0.1.1-1"})
                self.assertEqual(updater.action({}, "update_check", {})["stage"], "installing")
                plan.assert_not_called()

    def test_tor_plan_uses_only_native_installed_packages_and_feeds(self):
        commands = []
        versions = {"tor": "0.4.9.13-r1", "tor-basic": "", "tor-geoip": "0.4.9.13-r1"}

        def native(args, timeout=20, **kwargs):
            commands.append(args)
            if args[:3] == ["apk", "list", "--installed"]:
                name = args[-1]
                return subprocess.CompletedProcess(args, 0, f"{name} {versions[name]}\n" if versions[name] else "", "")
            if args == ["apk", "update"]:
                return subprocess.CompletedProcess(args, 0, "", "")
            if args[:3] == ["apk", "upgrade", "--simulate"]:
                return subprocess.CompletedProcess(args, 0, "(1/1) Upgrading tor (0.4.9.13-r1 -> 0.4.9.14-r1)\n", "")
            raise AssertionError(args)

        with patch.object(updater, "_platform", return_value=("25.12", "aarch64_cortex-a72", "apk")), \
             patch.object(updater, "_run", side_effect=native):
            plan = updater._tor_plan()
        self.assertEqual(plan["packages"], ["tor"])
        self.assertEqual(plan["installed"], {"tor": "0.4.9.13-r1", "tor-geoip": "0.4.9.13-r1"})
        self.assertEqual(commands[-2:], [["apk", "update"],
                         ["apk", "upgrade", "--simulate", "--no-network", "tor", "tor-geoip"]])

    def test_tor_feed_failure_never_starts_upgrade(self):
        with patch.object(updater, "_platform", return_value=("25.12", "aarch64_cortex-a72", "apk")), \
             patch.object(updater, "_tor_inventory", return_value=({"tor": "0.4.9.13-r1"}, ["tor"])), \
             patch.object(updater, "_run", return_value=subprocess.CompletedProcess([], 1, "", "feed unavailable")) as run:
            with self.assertRaisesRegex(ValueError, "configured iStoreOS package feeds"):
                updater._tor_plan()
        run.assert_called_once_with(["apk", "update"], 180)

    def test_tor_plan_rejects_unrelated_dependency_changes(self):
        def native(args, timeout=20, **kwargs):
            if args == ["apk", "update"]:
                return subprocess.CompletedProcess(args, 0, "", "")
            return subprocess.CompletedProcess(args, 0,
                "(1/2) Upgrading tor (old -> new)\n(2/2) Installing unrelated-lib (new)\n", "")
        with patch.object(updater, "_platform", return_value=("25.12", "aarch64_cortex-a72", "apk")), \
             patch.object(updater, "_tor_inventory", return_value=({"tor": "0.4.9.13-r1"}, ["tor"])), \
             patch.object(updater, "_run", side_effect=native):
            with self.assertRaisesRegex(ValueError, "other packages"):
                updater._tor_plan()

    def test_opkg_tor_basic_preview_uses_only_configured_feed_candidates(self):
        commands = []

        def native(args, timeout=20):
            commands.append(args)
            if args[:2] == ["opkg", "status"]:
                name = args[-1]
                version = "0.4.9.13-1" if name != "tor" else ""
                body = f"Package: {name}\nStatus: install ok installed\nVersion: {version}\n" if version else ""
                return subprocess.CompletedProcess(args, 0, body, "")
            if args == ["opkg", "list-upgradable"]:
                return subprocess.CompletedProcess(args, 0, "tor-basic - 0.4.9.13-1 - 0.4.9.14-1\ntor-geoip - 0.4.9.13-1 - 0.4.9.14-1\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")

        with patch.object(updater, "_platform", return_value=("24.10", "aarch64_cortex-a72", "opkg")), \
             patch.object(updater, "_run", side_effect=native):
            plan = updater._tor_plan()
        self.assertEqual(plan["packages"], ["tor-basic", "tor-geoip"])
        self.assertEqual(commands[-3:], [["opkg", "update"], ["opkg", "list-upgradable"],
                         ["opkg", "--noaction", "upgrade", "tor-basic", "tor-geoip"]])

    def test_tor_upgrade_rechecks_and_restarts_only_active_relay(self):
        plan = {"installed": {"tor": "0.4.9.13-r1", "tor-geoip": "0.4.9.13-r1"},
                "packages": ["tor"], "available": True, "manager": "apk", "message": "available"}
        commands = []

        def native(args, timeout=20, **kwargs):
            commands.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp, patch.object(updater, "ROOT", Path(tmp)), \
             patch.object(updater, "_tor_plan", return_value=plan), \
             patch.object(updater, "_tor_inventory", return_value=({"tor": "0.4.9.14-r1", "tor-geoip": "0.4.9.13-r1"}, ["tor", "tor-geoip"])), \
             patch.object(updater, "_run", side_effect=native), \
             patch.object(updater.state, "load", return_value={"relay": {"enabled": True}}), \
             patch.object(updater.subprocess, "run", side_effect=native):
            updater._tor_write("queued", "Starting", installed=plan["installed"], packages=plan["packages"])
            result = updater._tor_upgrade()
        self.assertEqual(result["stage"], "complete")
        self.assertEqual(commands, [["apk", "upgrade", "tor"], ["/etc/init.d/blankvpn-relay", "restart"]])

    def test_tor_upgrade_rejects_a_changed_plan(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(updater, "ROOT", Path(tmp)), \
             patch.object(updater, "_tor_plan", return_value={"packages": ["tor", "tor-geoip"],
                    "installed": {"tor": "old"}, "available": True}) as plan, \
             patch.object(updater.subprocess, "run") as command:
            updater._tor_write("queued", "Starting", installed={"tor": "old"}, packages=["tor"])
            with self.assertRaisesRegex(ValueError, "plan changed"):
                updater._tor_upgrade()
        plan.assert_called_once()
        command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
