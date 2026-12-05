#!/bin/sh
set -eu
arch=$1
dist=$(cd "$2" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sh "$dist"/*-25.12-*.run --extract "$work/packages"
for apk in "$dist"/*.apk; do cmp "$apk" "$work/packages/${apk##*/}"; done
case "$arch" in
    aarch64_cortex-a72)
        sh "$(dirname "$0")/test-bcm2711-packages.sh" 25.12 "$dist"
        exit $? ;;
    aarch64_cortex-a76)
        sh "$(dirname "$0")/test-bcm2711-packages.sh" 25.12 "$dist" rpi5
        exit $? ;;
    x86_64)
        target=x86/64
        sha=55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4 ;;
    aarch64_generic|aarch64_cortex-a53)
        target=armsr/armv8
        sha=8fcb00eb886d9add37e111a4ec43d47d57aa74742281c6a8f348a7a7ec37edb7 ;;
    *) exit 2 ;;
esac
image="openwrt-25.12.6-${target%/*}-${target#*/}-rootfs.tar.gz"
curl -fsSL --retry 3 "https://downloads.openwrt.org/releases/25.12.6/targets/$target/$image" -o "$work/rootfs"
echo "$sha  $work/rootfs" | sha256sum -c -
image_id=$(docker import "$work/rootfs")
docker run --rm --network none -v "$dist:/input:ro" "$image_id" /bin/sh -ec '
    arch=$1
    mkdir -p /var/run /var/lock /var/log
    # The ARM test rootfs is generic. apk ignores --arch for live-root add.
    if [ "$(apk --print-arch)" != "$arch" ]; then printf "\n%s\n" "$arch" >> /etc/apk/arch; fi
    apk --allow-untrusted add --no-network /input/blankvpn-cores-*.apk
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
