#!/bin/sh
# Invoked inside an ephemeral native rootfs with the stock series/arch feed URLs.
# The isolated container supplies router userspace, ubus and procd; routing stays off.
set -eu
series=$1
mkdir -p /var/run/ubus /var/lock /var/log
/sbin/ubusd -s /var/run/ubus/ubus.sock >/tmp/ubusd.log 2>&1 &
for attempt in $(seq 1 20); do
    [ ! -S /var/run/ubus/ubus.sock ] || break
    sleep 1
done
[ -S /var/run/ubus/ubus.sock ] || { cat /tmp/ubusd.log >&2; exit 1; }
/sbin/procd -S >/tmp/procd.log 2>&1 &
ubus -t 30 wait_for service || { cat /tmp/ubusd.log /tmp/procd.log >&2; exit 1; }
if [ -x /etc/init.d/rpcd ]; then /etc/init.d/rpcd start; fi
if [ "$series" = 24.10 ]; then
    opkg update
else
    apk update
fi
sh /input/*-"$series"-*.run
ubus -t 30 wait_for blankvpn
ubus call blankvpn status '{}' > /tmp/blankvpn-rpc.json
python3 -c 'import json; assert json.load(open("/tmp/blankvpn-rpc.json"))["ok"] is True'
# Drive one reversible LuCI-equivalent write through the real rpcd, procd worker and on-disk config.
PYTHONPATH=/usr/lib/blankvpn python3 - <<'RPC'
import base64
import json
import subprocess
import time
import state

def ubus(method, args):
    return json.loads(subprocess.check_output(["ubus", "call", "blankvpn", method, json.dumps(args)]))

def action(name, args):
    reply = ubus("action", {"name":name, "args":args})
    job = reply["job"]
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        result = ubus("action", {"name":"_poll","args":{"job":job,"offset":0}})
        if result.get("pending"):
            time.sleep(.2)
            continue
        assert result["ok"] and result["next"] == -1, result
        data = json.loads(base64.b64decode(result["data"]))
        assert data["ok"], data
        return data
    raise RuntimeError("The installed Blank VPN worker did not complete its first action")

assert not state.load()["enabled"]
created = action("device_save", {"interface":"lan","ip":"192.0.2.10","mode":"off","name":"Install check"})
assert created["id"] in [device["id"] for device in state.load()["devices"]]
action("device_delete", {"id":created["id"]})
assert not state.load()["enabled"]
RPC
python3 -c 'import yaml, cryptography'
PYTHONPATH=/usr/lib/blankvpn python3 - <<'CHECK'
from pathlib import Path
import updater

series, arch, manager = updater._platform()
names = {updater.APP, updater.CORES}
assert all(updater._installed(manager, name) for name in names)
extension = "ipk" if manager == "opkg" else "apk"
selected = {updater._metadata(path, manager)[0] for path in Path("/input").glob("*." + extension)}
assert names == selected, selected

import relay
import state
assert relay.status(state.load())["enabled"] is False
assert not (relay.RUN / "torrc").exists()
for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
    if table.exists():
        listeners = [line.split()[1] for line in table.read_text().splitlines()[1:] if line.split()[3] == "0A"]
        assert all(int(endpoint.split(":")[-1], 16) != relay.DEFAULT["port"] for endpoint in listeners)
CHECK
php8-cli -r 'foreach (["ctype","filter","curl","openssl"] as $ext) if (!extension_loaded($ext)) exit(1);'
/etc/init.d/blankvpn enabled
# rc.common "enabled" returns success for services with no START/STOP priority.
for link in /etc/rc.d/*blankvpn-relay; do
    [ ! -L "$link" ] || { echo "Unexpected Tor relay boot link: $link" >&2; exit 1; }
done
ubus call service list '{"name":"blankvpn-relay"}' | python3 -c 'import json,sys; assert not any(i.get("running") for i in json.load(sys.stdin).get("blankvpn-relay", {}).get("instances", {}).values())'
if [ -f /blankvpn-tests/pi4_smoke.py ]; then
    # Exercise the same installed worker, account status and list destinations as on the physical Pi.
    PYTHONDONTWRITEBYTECODE=1 python3 -B /blankvpn-tests/pi4_smoke.py
fi
if [ "$series" = 24.10 ]; then
    # A service probe can briefly hold opkg.lock after the first boot. This
    # container is isolated; wait for its lock before checking uninstall.
    removed=0
    for attempt in 1 2 3 4 5; do
        if opkg remove luci-app-blankvpn blankvpn-cores; then removed=1; break; fi
        sleep 1
    done
    [ "$removed" = 1 ]
else
    apk del luci-app-blankvpn blankvpn-cores
fi
test ! -e /usr/libexec/rpcd/blankvpn
test ! -e /usr/libexec/blankvpn/mihomo
