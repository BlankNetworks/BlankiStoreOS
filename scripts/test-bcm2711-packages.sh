#!/bin/sh
# Exercise both packages using the package database and feeds shipped on the Pi 4.
set -eu
series=$1
dist=$2
script_dir=$(cd "$(dirname "$0")" && pwd)
case "$series" in
    24.10)
        release=24.10.4
        sha=5f26ec22e4d48cc01c0396db597e44d36810df96c82f99016ed659b2dbcde4bd ;;
    25.12)
        release=25.12.6
        sha=0ddb84a616fdd5afa406297c79d3ff7717718aa7a8d942ed788cedd84a689eca ;;
    *) exit 2 ;;
esac
image="openwrt-$release-bcm27xx-bcm2711-rpi-4-squashfs-factory.img.gz"
work=$(mktemp -d)
image_id=
cleanup() {
    if [ -n "$image_id" ]; then docker image rm "$image_id" >/dev/null || :; fi
    sudo rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
curl -fsSL --retry 3 "https://downloads.openwrt.org/releases/$release/targets/bcm27xx/bcm2711/$image" -o "$work/image.gz"
echo "$sha  $work/image.gz" | sha256sum -c -
gzip -dc "$work/image.gz" >"$work/disk.img"
# Factory images contain a FAT boot partition followed by the squashfs system.
sfdisk --json "$work/disk.img" >"$work/partitions.json"
offset=$(python3 -c 'import json,sys; t=json.load(open(sys.argv[1]))["partitiontable"]; print(t["sectorsize"] * t["partitions"][1]["start"])' "$work/partitions.json")
unsquashfs -o "$offset" -cat "$work/disk.img" etc/openwrt_release >"$work/release"
grep -Fx "DISTRIB_RELEASE='$release'" "$work/release"
grep -Fx "DISTRIB_TARGET='bcm27xx/bcm2711'" "$work/release"
grep -Fx "DISTRIB_ARCH='aarch64_cortex-a72'" "$work/release"
sudo unsquashfs -no-progress -o "$offset" -d "$work/rootfs" "$work/disk.img"
sudo tar -C "$work/rootfs" --numeric-owner -cpf "$work/rootfs.tar" .
image_id=$(docker import "$work/rootfs.tar")
docker run --rm --cap-add NET_ADMIN -v "$dist:/input:ro" \
    -v "$script_dir/test-router-install.sh:/test-router.sh:ro" "$image_id" /bin/sh /test-router.sh "$series"
