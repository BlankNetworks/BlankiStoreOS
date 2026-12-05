#!/bin/sh
# Test the actual 24.10 opkg reader and native core loader in an isolated rootfs.
set -eu
arch=$1
dist=$(cd "$2" && pwd)
case "$arch" in
    aarch64_cortex-a72)
        exec sh "$(dirname "$0")/test-bcm2711-packages.sh" 24.10 "$dist" ;;
    aarch64_cortex-a76)
        exec sh "$(dirname "$0")/test-bcm2711-packages.sh" 24.10 "$dist" rpi5 ;;
    x86_64)
        target=x86/64
        sha=e7f8ab84eef55c7eb23492de7b0517dbc23fbedaa4abbb680fe64720c309dc03 ;;
    aarch64_generic|aarch64_cortex-a53)
        target=armsr/armv8
        sha=b9e784570872f0c3875d75c54eba842fa6f8a9fb2503897080db240fff6431a3 ;;
    *) exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
image="openwrt-24.10.4-${target%/*}-${target#*/}-rootfs.tar.gz"
curl -fsSL --retry 3 "https://downloads.openwrt.org/releases/24.10.4/targets/$target/$image" -o "$work/rootfs"
echo "$sha  $work/rootfs" | sha256sum -c -
image_id=$(docker import "$work/rootfs")
docker run --rm --network none -v "$dist:/input:ro" "$image_id" /bin/sh -ec '
    arch=$1
    mkdir -p /var/run /var/lock /var/log
    # The ARM system image is generic. Both core packages target ARMv8-A.
    if ! opkg print-architecture | grep -q "^arch $arch "; then
        printf "arch %s 50\n" "$arch" >> /etc/opkg.conf
    fi
    opkg install /input/blankvpn-cores_*.ipk
    opkg status blankvpn-cores | grep -q "Status: install .* installed"
    /usr/libexec/blankvpn/mihomo -v
    /usr/libexec/blankvpn/xray version
    /usr/libexec/blankvpn/sing-box version
    /usr/libexec/blankvpn/tun2socks --version
' test-opkg "$arch"
if [ "$arch" != aarch64_cortex-a53 ]; then
    script_dir=$(cd "$(dirname "$0")" && pwd)
    docker run --rm --cap-add NET_ADMIN -v "$dist:/input:ro" -v "$script_dir/test-router-install.sh:/test-router.sh:ro" \
        "$image_id" /bin/sh /test-router.sh 24.10
fi
docker image rm "$image_id" >/dev/null
