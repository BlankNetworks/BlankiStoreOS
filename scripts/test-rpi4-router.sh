#!/bin/sh
# Runs in the staged test directory on the target. Leaves the installed package in place.
set -eu
umask 077
cd "$(dirname "$0")/.."
die() { echo "FAIL $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "Root on the Pi is required."
[ -r /etc/openwrt_release ] || die "iStoreOS release information is missing."
. /etc/openwrt_release
model=$(ubus call system board | jsonfilter -e '@.model')
printf 'Board: %s\nFirmware: %s %s (%s)\nTarget: %s / %s\n' \
    "$model" "$DISTRIB_ID" "$DISTRIB_RELEASE" "$DISTRIB_REVISION" "$DISTRIB_TARGET" "$DISTRIB_ARCH"
case "$model" in 'Raspberry Pi 4 Model B'*) ;; *) die "Expected a Raspberry Pi 4 Model B.";; esac
[ "$DISTRIB_ID/$DISTRIB_TARGET/$DISTRIB_ARCH" = 'iStoreOS/bcm27xx/bcm2711/aarch64_cortex-a72' ] || die "Unexpected firmware or target."
df -h /tmp /overlay
version=$(cat packaging/version)
case "$DISTRIB_RELEASE" in
    25.12|25.12.*)
        series=25.12
        target="${version%-*}-r${version##*-}"
        inventory() { apk list --installed --manifest > "$PWD/.installed"; }
        installed() { awk -v pkg="$1" '$1==pkg {print $2}' "$PWD/.installed"; }
        ;;
    24.10|24.10.*)
        opkg print-architecture | awk '{print $2}' | grep -Fxq "$DISTRIB_ARCH" || die "opkg does not accept the Pi 4 package architecture."
        series=24.10
        target=$version
        inventory() { opkg list-installed > "$PWD/.installed"; }
        installed() { awk -v pkg="$1" '$1==pkg {print $3}' "$PWD/.installed"; }
        ;;
    *) die "Unsupported iStoreOS version $DISTRIB_RELEASE." ;;
esac
cache="$PWD/dist/pi4-input/$version"
asset="blankvpn-$version-istoreos-$series-$DISTRIB_ARCH.run"
if [ -f "$cache/$asset" ]; then
    (cd "$cache" &&
        awk -v asset="$asset" '$2==asset { print $1 "  " asset; count++ } END { exit count != 1 }' SHA256SUMS >selected.sha256 &&
        sha256sum -c selected.sha256) || die "The staged installer checksum does not match the release."
fi
install_release() {
    if [ ! -f "$cache/$asset" ]; then
        sh scripts/install.sh
    elif [ "$1" = upgrade ] && [ "$series" = 25.12 ]; then
        bundle="$PWD/upgrade"
        sh "$cache/$asset" --extract "$bundle" || return 1
        set -- "$bundle/luci-app-blankvpn-$target.noarch.apk" "$bundle/blankvpn-cores-$target.$DISTRIB_ARCH.apk"
        [ -f "$1" ] && [ -f "$2" ] || die "The staged release lacks one of the matching APKs."
        if apk add --simulate --no-network --allow-untrusted "$@"; then
            echo "Installing the verified APKs offline using the Pi's installed dependencies."
            apk add --no-network --allow-untrusted "$@"
        else
            echo "Native dependencies need the configured feeds. Running the verified local installer."
            sh "$cache/$asset"
        fi
    else
        sh "$cache/$asset"
    fi
}
if [ -f "$cache/china-fixture/manifest.json" ] && [ -f "$cache/china-fixture/current.json.gz" ]; then
    export BLANKVPN_TEST_CHINA_DIR="$cache/china-fixture"
fi

inventory
app=$(installed luci-app-blankvpn)
cores=$(installed blankvpn-cores)
if [ -z "$app$cores" ]; then
    [ ! -e /etc/blankvpn/config.json ] || die "Existing Blank VPN settings found without an installed package. Review before starting the service."
    printf 'Installing Blank VPN %s on %s.\n' "$version" "$model"
    install_release fresh || die "The release installer failed. Feature tests have not run."
    printf 'PASS release installer returned success\n'
elif [ "$app" = "$target" ] && [ "$cores" = "$target" ]; then
    echo "Testing the existing installation ($target)."
elif [ -n "$app" ] && [ -n "$cores" ] && PYTHONPATH=/usr/lib/blankvpn python3 -B -c '
import sys
from updater import _version
a, c, target = map(_version, sys.argv[1:])
sys.exit(0 if a <= target and c <= target else 1)' "$app" "$cores" "$target"; then
    echo "Upgrading Blank VPN app $app and cores $cores to $target."
    install_release upgrade || die "The release upgrade failed. See the package manager output above."
    echo "PASS release upgrade returned success"
else
    die "Existing packages differ from this test release. App=${app:-absent} cores=${cores:-absent} expected=$target"
fi
inventory
[ "$(installed luci-app-blankvpn)" = "$target" ] && [ "$(installed blankvpn-cores)" = "$target" ] || die "Native package database does not show both packages at $target."
echo "PASS app and cores registered at $target"
ubus -t 30 wait_for blankvpn || die "Blank VPN did not register with rpcd within 30 seconds."
export PYTHONPATH=/usr/lib/blankvpn PYTHONDONTWRITEBYTECODE=1
result=0
python3 -B tests/pi4_smoke.py || result=1
for scenario in wireguard openvpn routing; do
    code=0
    python3 -B tests/pi4_isolated.py "$scenario" || code=$?
    case "$code" in
        0) echo "PASS $scenario isolated traffic test" ;;
        77) : ;; # The probe printed the missing prerequisite.
        *) echo "FAIL $scenario isolated traffic test ($code)"; result=1 ;;
    esac
done
if command -v tailscale >/dev/null; then
    if tailscale status --json 2>/dev/null | python3 -c 'import json,sys; print("Tailscale backend:", json.load(sys.stdin)["BackendState"])'; then
        echo "PASS Tailscale status query"
    else
        echo "SKIP Tailscale status (daemon unavailable)"
    fi
else
    echo "SKIP optional Tailscale (client not installed)"
fi
echo "SKIP external provider logins, tailnet exit traffic and public Tor connectivity (no live credentials or external peer used)"
if [ "$result" = 0 ]; then echo "Hardware checks completed with no failures. Review any SKIP lines above."; fi
exit "$result"
