#!/bin/sh
# Exercise both packages using the package database and feeds shipped on Raspberry Pi images.
set -eu
series=$1
dist=$2
board=${3:-rpi4}
script_dir=$(cd "$(dirname "$0")" && pwd)
case "$board" in
    rpi4) target=bcm2711; model=rpi-4; arch=aarch64_cortex-a72 ;;
    rpi5) target=bcm2712; model=rpi-5; arch=aarch64_cortex-a76 ;;
    *) exit 2 ;;
esac
case "$series" in
    24.10)
        release=24.10.4
        if [ "$board" = rpi4 ]; then sha=5f26ec22e4d48cc01c0396db597e44d36810df96c82f99016ed659b2dbcde4bd
        else sha=0b6645527b9e75d14724a5a9391d060fa71e6c4173912176e95d45bbd91237ac; fi ;;
    25.12)
        release=25.12.6
        if [ "$board" = rpi4 ]; then sha=0ddb84a616fdd5afa406297c79d3ff7717718aa7a8d942ed788cedd84a689eca
        else sha=8a7e79684fa3c17ca713cee407784a2b8409f24811447dae70280ffa3db491a0; fi ;;
    *) exit 2 ;;
esac
image="openwrt-$release-bcm27xx-$target-$model-squashfs-factory.img.gz"
work=$(mktemp -d)
image_id=
cleanup() {
    if [ -n "$image_id" ]; then docker image rm "$image_id" >/dev/null || :; fi
    sudo rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
curl -fsSL --retry 3 "https://downloads.openwrt.org/releases/$release/targets/bcm27xx/$target/$image" -o "$work/image.gz"
echo "$sha  $work/image.gz" | sha256sum -c -
gzip -dc "$work/image.gz" >"$work/disk.img"
# Factory images contain a FAT boot partition followed by the squashfs system.
sfdisk --json "$work/disk.img" >"$work/partitions.json"
offset=$(python3 -c 'import json,sys; t=json.load(open(sys.argv[1]))["partitiontable"]; print(t["sectorsize"] * t["partitions"][1]["start"])' "$work/partitions.json")
unsquashfs -o "$offset" -cat "$work/disk.img" etc/openwrt_release >"$work/release"
grep -Fx "DISTRIB_RELEASE='$release'" "$work/release"
grep -Fx "DISTRIB_TARGET='bcm27xx/$target'" "$work/release"
grep -Fx "DISTRIB_ARCH='$arch'" "$work/release"
sudo unsquashfs -no-progress -o "$offset" -d "$work/rootfs" "$work/disk.img"
sudo tar -C "$work/rootfs" --numeric-owner -cpf "$work/rootfs.tar" .
image_id=$(docker import "$work/rootfs.tar")
docker run --rm --cap-add NET_ADMIN -v "$dist:/input:ro" \
    -v "$script_dir/test-router-install.sh:/test-router.sh:ro" "$image_id" /bin/sh /test-router.sh "$series"
