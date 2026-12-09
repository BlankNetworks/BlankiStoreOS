#!/bin/sh
# Download the matching release installer and verify it against SHA256SUMS.
set -eu
version=0.2.0-26
base="https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v$version"
[ "$(id -u)" = 0 ] || { echo 'Run as root on the iStoreOS router.' >&2; exit 1; }
[ -r /etc/openwrt_release ] || { echo 'iStoreOS release information is unavailable.' >&2; exit 1; }
. /etc/openwrt_release
case "${DISTRIB_RELEASE:-}" in
    24.10|24.10.*) series=24.10; archs=$(opkg print-architecture | awk '{ print $2 }') ;;
    25.12|25.12.*) series=25.12; archs=${DISTRIB_ARCH:-}; [ -n "$archs" ] || archs=$(cat /etc/apk/arch 2>/dev/null || apk --print-arch) ;;
    *) echo "Unsupported firmware series: ${DISTRIB_RELEASE:-unknown}" >&2; exit 1 ;;
esac
arch=
for target in x86_64 aarch64_cortex-a76 aarch64_cortex-a72 aarch64_cortex-a53 aarch64_generic; do
    if echo "$archs" | grep -qxF "$target"; then arch="$target"; break; fi
done
[ -n "$arch" ] || { echo "Unsupported package architecture: $archs" >&2; exit 1; }
name="blankvpn-$version-istoreos-$series-$arch.run"
umask 077
folder=$(mktemp -d "${TMPDIR:-/tmp}/blankvpn-fetch.XXXXXX")
trap 'rm -rf "$folder"' EXIT
trap 'exit 1' HUP INT TERM
cd "$folder"
wget -O SHA256SUMS "$base/SHA256SUMS"
wget -O "$name" "$base/$name"
awk -v asset="$name" '$2==asset { print $1 "  " asset; found++ } END { exit found!=1 }' SHA256SUMS > selected.sha256
sha256sum -c selected.sha256
sh "$name"
