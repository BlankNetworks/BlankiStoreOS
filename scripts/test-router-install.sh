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
CHECK
php8-cli -r 'foreach (["ctype","filter","curl","openssl"] as $ext) if (!extension_loaded($ext)) exit(1);'
/etc/init.d/blankvpn enabled
if /etc/init.d/blankvpn-relay enabled; then echo "Tor relay enabled unexpectedly" >&2; exit 1; fi
if [ "$series" = 24.10 ]; then
    opkg remove luci-app-blankvpn blankvpn-cores
else
    apk del luci-app-blankvpn blankvpn-cores
fi
test ! -e /usr/libexec/rpcd/blankvpn
test ! -e /usr/libexec/blankvpn/mihomo
