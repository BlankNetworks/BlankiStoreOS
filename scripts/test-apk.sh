#!/bin/sh
set -eu
arch=$1
dist=$(cd "$2" && pwd)
case "$arch" in
    x86_64)
        target=x86/64
        sha=11c2f26b9d48c02cbdb3b63d499e1f6413ed62bcdbbea78937b12279b95acb1e ;;
    aarch64_generic|aarch64_cortex-a53)
        target=armsr/armv8
        sha=d5e42b396d7f64697c65a884912107b49e05d2b2f2c00a251f94c44f8deef507 ;;
    *) exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sh "$dist"/*-25.12-*.run --extract "$work/packages"
for apk in "$dist"/*.apk; do cmp "$apk" "$work/packages/${apk##*/}"; done
image="openwrt-25.12.0-${target%/*}-${target#*/}-rootfs.tar.gz"
curl -fsSL --retry 3 "https://downloads.openwrt.org/releases/25.12.0/targets/$target/$image" -o "$work/rootfs"
echo "$sha  $work/rootfs" | sha256sum -c -
image_id=$(docker import "$work/rootfs")
docker run --rm --network none -v "$dist:/input:ro" "$image_id" /bin/sh -ec '
    arch=$1
    mkdir -p /var/run /var/lock /var/log
    apk --allow-untrusted --arch "$arch" add --no-network /input/blankvpn-cores-*.apk
    apk info --installed blankvpn-cores
    apk verify --allow-untrusted /input/luci-app-blankvpn-*.apk
    /usr/libexec/blankvpn/mihomo -v
    /usr/libexec/blankvpn/xray version
    /usr/libexec/blankvpn/sing-box version
    /usr/libexec/blankvpn/tun2socks --version
' test-apk "$arch"
if [ "$arch" != aarch64_cortex-a53 ]; then
    script_dir=$(cd "$(dirname "$0")" && pwd)
    docker run --rm --cap-add NET_ADMIN -v "$dist:/input:ro" -v "$script_dir/test-router-install.sh:/test-router.sh:ro" \
        "$image_id" /bin/sh /test-router.sh 25.12
fi
docker image rm "$image_id" >/dev/null
