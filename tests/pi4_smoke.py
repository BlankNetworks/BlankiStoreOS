"""Exercise installed Blank VPN services and local data paths on a running router."""
import base64
from contextlib import contextmanager, ExitStack
import importlib.util
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid


LIB = "/usr/lib/blankvpn"
CORES = "/usr/libexec/blankvpn"
TESTS = Path(__file__).resolve().parent
sys.path.insert(0, LIB)
sys.dont_write_bytecode = True


class Skip(Exception):
    pass


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def ubus(obj, method, args):
    output = subprocess.check_output(
        ["ubus", "-t", "8", "call", obj, method, json.dumps(args)], timeout=10,
    )
    return json.loads(output)


def services():
    subprocess.run(["/etc/init.d/blankvpn", "enabled"], check=True, timeout=8)
    for attempt in range(12):
        instances = ubus("service", "list", {"name": "blankvpn"}).get("blankvpn", {}).get("instances", {})
        if all(instances.get(name, {}).get("running") is True for name in ("supervisor", "worker", "health")):
            return
        if attempt < 11:
            time.sleep(1)
    raise RuntimeError("procd did not report all three Blank VPN services running")


def acl():
    key = "luci-app-blankvpn"
    acl = json.loads(Path("/usr/share/rpcd/acl.d/luci-app-blankvpn.json").read_text())[key]
    require(set(acl["read"]["ubus"]["blankvpn"]) == {"status", "read_part"}
            and set(acl["read"]) == {"ubus"} and set(acl["read"]["ubus"]) == {"blankvpn"}
            and acl["write"] == {"ubus": {"blankvpn": ["action"]}}, "unexpected rpcd permissions")
    menu = json.loads(Path("/usr/share/luci/menu.d/luci-app-blankvpn.json").read_text())["admin/services/blankvpn"]
    view = menu["action"].get("path", "")
    require(menu["depends"]["acl"] == [key] and menu["action"].get("type") == "view" and
            view.startswith("blankvpn/dashboard-") and len(view) == len("blankvpn/dashboard-") + 12,
            "LuCI menu or access control is missing")
    require(Path("/www/luci-static/resources/view", view + ".js").is_file(), "LuCI view is missing")
    for method in ("status", "action"):
        access = ubus("session", "access", {"ubus_rpc_session": "0" * 32, "scope": "ubus",
                                            "object": "blankvpn", "function": method})
        require(access.get("access") is False, "anonymous rpcd session has access to " + method)


def dashboard_status():
    reply = ubus("blankvpn", "status", {})
    token = reply["token"]
    raw = bytearray()
    while True:
        require(reply.get("ok") is True, "rpcd rejected the status read")
        raw.extend(base64.b64decode(reply["data"], validate=True))
        if len(raw) > 1024 * 1024:
            raise Skip("dashboard snapshot exceeds the 1 MiB on-router test budget")
        if reply["next"] == -1:
            break
        require(reply["next"] == len(raw) and reply["data"], "invalid chunk offset")
        reply = ubus("blankvpn", "read_part", {"token": token, "offset": len(raw)})
    status = json.loads(raw)
    require(status.get("ok") is True and status.get("version") and isinstance(status.get("enabled"), bool)
            and isinstance(status.get("runtime"), dict) and isinstance(status.get("devices"), list)
            and isinstance(status.get("lists"), list), "incomplete dashboard status")
    from list_store import CHINA_ID
    row = next((item for item in status["lists"] if item.get("id") == CHINA_ID), {})
    require(row.get("name") == "China Rules" and row.get("managed"),
            "the live dashboard is missing its managed China Rules row")
    print("  Live China Rules: snapshot %s, destination %s" %
          ("available" if status.get("china", {}).get("available") else "not downloaded",
           "assigned" if row.get("server") else "unassigned"), flush=True)


def action(rpc, name, args, wait_seconds=35, acknowledge_disposable_runtime=False):
    # The disposable CRUD worker has no supervisor. Tor saves wait for a
    # matching runtime revision, so acknowledge only the revision it actually
    # wrote under the isolated temporary state tree.
    if acknowledge_disposable_runtime:
        import state
        previous_revision = state.load().get("revision")
    result = rpc("action", {"name": name, "args": args})
    require(result.get("ok") is True and "job" in result, name + " was not queued")
    until = time.monotonic() + wait_seconds
    while time.monotonic() < until:
        reply = rpc("action", {"name": "_poll", "args": {"job": result["job"], "offset": 0}})
        require(reply.get("ok") is True, name + " could not be polled")
        if reply.get("pending"):
            if acknowledge_disposable_runtime:
                cfg = state.load()
                revision = cfg.get("revision")
                if revision and revision != previous_revision:
                    state.save(state.RUN / "runtime.json", {"revision": revision, "errors": []})
            time.sleep(.3)
            continue
        require(reply.get("next") == -1, "unexpected size of " + name + " reply")
        data = json.loads(base64.b64decode(reply["data"], validate=True))
        require(data.get("ok") is True, name + " failed on the worker")
        return data
    raise RuntimeError(name + " timed out waiting for the worker")


def live_queue():
    def rpc(method, args):
        return ubus("blankvpn", method, args)

    import state
    import updater

    config = state.ETC / "config.json"
    if config.is_file() and config.stat().st_size > 1024 * 1024:
        raise Skip("large active configuration; avoiding the worker's configuration copy")
    if (state.ETC / "private-restore-pending.json").exists():
        raise Skip("router has a private settings restore in progress")
    # update_status reads the cached updater state without downloading anything.
    require(isinstance(action(rpc, "update_status", {}).get("stage"), str), "invalid updater status")
    require(isinstance(action(rpc, "tor_update_status", {}).get("stage"), str), "invalid Tor updater status")
    _, _, manager = updater._platform()
    installed_tor, packages = updater._tor_inventory(manager)
    require(all(installed_tor[name] for name in packages), "native Tor packages are missing")
    print("  Native Tor packages: " + ", ".join(name + " " + installed_tor[name] for name in packages), flush=True)
    for provider in ("azire", "ivpn", "mullvad", "mysterium", "nord", "pia"):
        response = action(rpc, "provider_status", {"provider": provider})
        require(isinstance(response.get("authenticated"), bool), "invalid saved-account status: " + provider)
    print("  Verified the six saved-account status handlers", flush=True)


def github_lookup():
    try:
        subprocess.run([sys.executable, "-c",
                        "import socket; socket.getaddrinfo('github.com', 443, type=socket.SOCK_STREAM)"],
                       check=True, capture_output=True, timeout=8)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        raise Skip("router could not resolve github.com; online package and list updates need working DNS") from None


def fixture_crud():
    import extras
    import state
    import transport
    import updater

    # A live save sets the supervisor's reload marker, even for a disabled row.
    # Exercise the installed worker and durable save path on tmpfs without a supervisor.
    with tempfile.TemporaryDirectory(prefix="blankvpn-crud-", dir="/tmp") as tmp, ExitStack() as paths:
        root = Path(tmp)
        for module, attr, path in ((state, "ETC", "etc"), (state, "RUN", "run"), (transport, "RUN", "run"),
                                   (extras, "STATE", "etc"), (updater, "ROOT", "update")):
            paths.callback(setattr, module, attr, getattr(module, attr))
            setattr(module, attr, root / path)
        worker = os.fork()
        if not worker:
            try:
                signal.signal(signal.SIGTERM, signal.SIG_DFL)
                if os.environ.get("BLANKVPN_TEST_CHINA_DIR"):
                    fixture = Path(os.environ["BLANKVPN_TEST_CHINA_DIR"]).resolve(strict=True)

                    def staged_snapshot(name, limit):
                        require(name in ("manifest.json", "current.json.gz"), "unexpected snapshot filename")
                        with (fixture / name).open("rb") as stream:
                            data = stream.read(limit + 1)
                        require(len(data) <= limit, "oversized staged snapshot")
                        return data

                    # Only the disposable worker reads these files. The installed importer
                    # still checks both hashes, decompression bounds, domains and addresses.
                    extras._fetch_china = staged_snapshot
                    print("  Testing China Rules with the snapshot transferred from the SSH client", flush=True)
                transport.worker()
            finally:
                os._exit(1)
        try:
            rpc = transport.rpc
            dns = action(rpc, "list_save", {"name": "Pi smoke DNS", "enabled": False,
                                           "domains": ["first.invalid"], "cidrs": []})["id"]
            dev = action(rpc, "device_save", {"name": "Pi smoke device", "enabled": False, "interface": "lan",
                                             "ip": "192.0.2.10", "mode": "off", "kill_switch": False})["id"]
            action(rpc, "list_save", {"id": dns, "domains": ["second.invalid"]})
            row = action(rpc, "list_get", {"id": dns})["list"]
            require(row["enabled"] is False and row["domains"] == ["second.invalid"], "DNS list edit was lost")
            saved = state.load()
            require(saved["enabled"] is False and len(saved["devices"]) == 1 and saved["devices"][0]["id"] == dev
                    and saved["devices"][0]["enabled"] is False, "disabled device was not saved")
            action(rpc, "device_delete", {"id": dev})
            action(rpc, "list_delete", {"id": dns})
            saved = state.load()
            require(saved["enabled"] is False and not saved["devices"] and not saved["lists"],
                    "deleted entries still present")
            # This worker writes to temporary state and has no supervisor.
            action(rpc, "proxy_manual", {"name": "Hardware test", "protocol": "socks5",
                                         "host": "192.0.2.1", "port": 1080})
            saved_proxy = state.load()["servers"][0]["id"]
            tor_id = action(rpc, "proxy_tor", {"name": "Tor", "enabled": True},
                            acknowledge_disposable_runtime=True)["id"]
            tor = next(row for row in state.load()["servers"] if row["id"] == tor_id)
            require(tor["enabled"] and tor["lan_socks"], "Enable TOR did not include LAN access")
            action(rpc, "proxy_tor", {"name": "Tor", "enabled": False},
                   acknowledge_disposable_runtime=True)
            tor = next(row for row in state.load()["servers"] if row["id"] == tor_id)
            require(not tor["enabled"] and not tor["lan_socks"], "Disable TOR left LAN access enabled")
            managed = action(rpc, "china_update", {}, wait_seconds=120)["list"]
            require(managed["managed"] and managed["domain_count"] and managed["cidr_count"],
                    "empty China Rules snapshot")
            for destination in (saved_proxy, "direct", ""):
                changed = action(rpc, "list_destination", {"id": managed["id"], "server": destination})
                require(changed["list"]["server"] == destination, "incorrect saved China Rules destination")
                saved = state.load()
                stored = next(row for row in saved["lists"] if row["id"] == managed["id"])
                require(stored["server"] == destination and not saved["enabled"],
                        "China Rules assignment was not persisted safely")
            print(f"  China Rules: {managed['domain_count']} domains, {managed['cidr_count']} IP ranges; "
                  "assigned saved proxy, ISP and unassigned", flush=True)
        finally:
            try:
                os.kill(worker, signal.SIGTERM)
            except ProcessLookupError:
                pass
            os.waitpid(worker, 0)


def versions():
    import proxy_runtime

    for item in proxy_runtime.cores():
        require(item["installed"], item["name"] + " binary did not start")
        print("  " + item["name"] + "  " + item["version"], flush=True)


@contextmanager
def netns():
    if not shutil.which("ip"):
        raise Skip("ip is unavailable")
    name = "blankvpn-test-" + uuid.uuid4().hex
    add = subprocess.run(["ip", "netns", "add", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if add.returncode:
        raise Skip("router cannot create a temporary network namespace")
    try:
        yield name
    finally:
        subprocess.run(["ip", "netns", "del", name], check=True, timeout=10)


def verify_isolation():
    current = os.readlink("/proc/self/ns/net")
    expected = Path("/var/run/netns") / os.environ["BLANKVPN_FIXTURE_NAMESPACE"]
    if (current in {os.environ["BLANKVPN_OUTER_NETNS"], os.readlink("/proc/1/ns/net")}
            or not os.path.samefile("/proc/self/ns/net", expected)):
        raise Skip("process did not enter the newly created network namespace")

    # OpenWrt tunnel modules can create a disabled fallback device per namespace,
    # e.g. tunl0, gre0, or ip6tnl0. Check whether any interface can carry traffic.
    def ip_json(*args):
        return json.loads(subprocess.check_output(["ip", "-j", *args], timeout=8))

    addresses = ip_json("-d", "address", "show")
    links = {row["ifname"]: row["ifindex"] for row in addresses}
    sysfs = {p.name: int((p / "ifindex").read_text()) for p in Path("/sys/class/net").iterdir() if p.is_dir()}
    if not links.get("lo") or links != sysfs or links != {name: i for i, name in socket.if_nameindex()}:
        raise Skip("sysfs and netlink do not describe the same isolated interfaces")
    tunnels = {"ipip", "sit", "gre", "gretap", "erspan", "ip6gre", "ip6gretap", "ip6erspan",
               "ip6tnl", "vti", "vti6"}
    for row in addresses:
        if row["ifname"] == "lo":
            if "LOOPBACK" not in row["flags"]:
                raise Skip("lo is not a loopback interface")
        elif ("UP" in row["flags"] or row.get("addr_info")
              or row.get("linkinfo", {}).get("info_kind") not in tunnels):
            raise Skip("namespace contains an active, addressed or non-tunnel interface: " + row["ifname"])
    for family in ("-4", "-6"):
        for route in ip_json(family, "route", "show", "table", "all"):
            if route.get("type") in {"unreachable", "blackhole", "prohibit", "throw"}:
                continue
            if route.get("dst", "default") in {"default", "0.0.0.0/0", "::/0"} or route.get("dev") != "lo":
                raise Skip("namespace contains a forwarding route outside loopback")
    subprocess.run(["ip", "link", "set", "dev", "lo", "up"], check=True, timeout=8)


def fixture_process(mode):
    # Executed in a separate Python process, inside the namespace for TUN and Tor.
    # Preload the installed modules before the adjacent fixtures add their source path.
    import proxy_runtime
    import tor_client

    require(Path(proxy_runtime.__file__).resolve().parent == Path(LIB)
            and Path(tor_client.__file__).resolve().parent == Path(LIB), "unexpected runtime module path")
    if mode in ("tun", "tor"):
        try:
            verify_isolation()
        except (Skip, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            print("Isolation check skipped: " + str(error), flush=True)
            return 77
    if mode == "tun":
        import fcntl
        import struct

        # TUNSETIFF without TUNSETPERSIST creates a device just until the fd closes.
        try:
            with open("/dev/net/tun", "rb+", buffering=0) as tun:
                fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH22x", b"bvpcheck%d", 0x1001))
        except OSError:
            print("kernel TUN unavailable in the temporary namespace", flush=True)
            return 77
    if mode == "tor":
        sys.argv = [str(TESTS / "tor-client-linux.py")]
    else:
        os.environ["BLANKVPN_TEST_TUN"] = "1" if mode == "tun" else "0"
        sys.argv = [str(TESTS / "proxy_core_smoke.py"), CORES]
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    runpy.run_path(sys.argv[0], run_name="__main__")
    return 0


def core_fixture(mode):
    import proxy_runtime

    memory = Path("/proc/meminfo").read_text().splitlines()
    available = next((int(row.split()[1]) for row in memory if row.startswith("MemAvailable:")), 0)
    if available < 128 * 1024:
        raise Skip("less than 128 MiB available RAM")
    try:
        has_mock = importlib.util.find_spec("unittest.mock") is not None
    except ModuleNotFoundError:
        has_mock = False
    if not has_mock:
        raise Skip("Python unittest.mock is unavailable for the fixture")
    if mode == "tor":
        try:
            proxy_runtime._bin("tor")
        except ValueError:
            raise Skip("optional native Tor client is unavailable") from None
    with ExitStack() as scope:
        name = scope.enter_context(netns()) if mode in ("tun", "tor") else ""
        prefix = ["ip", "netns", "exec", name] if name else []
        tmp = Path(scope.enter_context(tempfile.TemporaryDirectory(prefix="blankvpn-core-", dir="/tmp")))
        # Tor drops privileges before accessing its cookie/cache. Its children have private directories.
        tmp.chmod(0o711 if mode == "tor" else 0o700)
        env = dict(os.environ, TMPDIR=str(tmp), PYTHONDONTWRITEBYTECODE="1", BLANKVPN_FIXTURE_NAMESPACE=name,
                   BLANKVPN_OUTER_NETNS=os.readlink("/proc/self/ns/net"))
        with subprocess.Popen([*prefix, sys.executable, "-B", str(Path(__file__).resolve()), "--fixture", mode],
                              env=env) as child:
            try:
                result = child.wait(timeout=140)
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                # Retire only process IDs recorded by this invocation (runtime checks PID start times).
                for statefile in tmp.glob("*/" + ("runtime" if mode == "tor" else "core") + "/state.json"):
                    proxy_runtime._clean(statefile.parent)
        if result == 77:
            raise Skip("kernel isolation or TUN support unavailable; see probe above")
        require(result == 0, "fixture exited with status %d" % result)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--fixture" and sys.argv[2] in ("loopback", "tun", "tor"):
        return fixture_process(sys.argv[2])
    require(len(sys.argv) == 1 and os.geteuid() == 0, "run python3 -B tests/pi4_smoke.py as root")
    # Ensure the tests cannot be silently optimized away through the SSH environment.
    require(__debug__, "run without Python optimization")
    os.environ.pop("PYTHONOPTIMIZE", None)
    os.umask(0o077)

    def stop(signum, _frame):
        raise SystemExit(128 + signum)

    for signum in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, stop)
    passed = skipped = failures = 0
    for name, check in (("router DNS for online GitHub updates", github_lookup), ("procd service and boot registration", services), ("LuCI view and rpcd guest ACL", acl),
                        ("live LuCI status over ubus", dashboard_status), ("live read-only action queue", live_queue),
                        ("installed worker, temporary device and list CRUD, managed China destination changes", fixture_crud),
                        ("installed core executables", versions),
                        ("loopback HTTP through Mihomo, Xray and sing-box SOCKS", lambda: core_fixture("loopback")),
                        ("tun2socks HTTP through all three cores in isolated network", lambda: core_fixture("tun")),
                        ("local Tor control and SOCKS listeners in isolated network", lambda: core_fixture("tor"))):
        try:
            check()
            print("PASS " + name, flush=True)
            passed += 1
        except Skip as reason:
            print("SKIP " + name + " — " + str(reason), flush=True)
            skipped += 1
        except Exception as error:
            print("FAIL " + name + " — " + str(error), flush=True)
            failures += 1
    print(f"Installed service and core checks: {passed} passed, {skipped} skipped, {failures} failed.", flush=True)
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
