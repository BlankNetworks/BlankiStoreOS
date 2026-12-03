#!/bin/sh
# Read the publisher's squashfs from a disposable image. No block device is mounted or written.
set -eu
board=$1
dist=$(cd "$2" && pwd)
script_dir=$(cd "$(dirname "$0")" && pwd)
build=25.12.6-2026102312
case "$board" in
    x86_64)
        directory=x86_64_efi
        file="istoreos-$build-x86-64-squashfs-combined-efi.img.gz"
        # https://site.istoreos.com/firmware/x86_64/ (UEFI, published at 15:19 Beijing time)
        md5=fffa6ddab075ad9374d35be8603f6f1b
        expected_target=x86/64
        expected_arch=x86_64
        ;;
    r5s)
        directory=r5s
        file="istoreos-$build-r5s-squashfs.img.gz"
        # https://site.istoreos.com/firmware/r5s/
        md5=7cb4fbd7788fe4decd859f978dfdbe2a
        expected_target=rockchip/armv8
        expected_arch=aarch64_generic
        ;;
    *) echo "Expected x86_64 or r5s" >&2; exit 2 ;;
esac
work=$(mktemp -d)
image_id=
cleanup() {
    if [ -n "$image_id" ]; then docker image rm "$image_id" >/dev/null || :; fi
    # unsquashfs must preserve the image's own UID/GID and permissions.
    sudo rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
primary="https://fw.koolcenter.com/iStoreOS/$directory/$file"
mirror="https://downloads.sourceforge.net/project/istoreos/iStoreOS/$directory/$file"
fetch() {
    curl --fail --silent --show-error --location --retry 1 --connect-timeout 15 --max-time 150 \
        --proto '=https' --proto-redir '=https' "$1" -o "$2"
}
check_download() {
    printf '%s  %s\n' "$md5" "$1" | md5sum --check --status
}
# Only MD5 is published in the upstream device catalog. Fetch the identical pinned build
# over separate TLS distribution paths; report the stronger digest for each verified copy.
receive() {
    key=$1
    echo "Retrieving $file from $key"
    if ! fetch "$2" "$work/$key.gz"; then
        echo "Distribution mirror unavailable: $key" >&2
        return 1
    fi
    if [ "$(od -An -N2 -tx1 "$work/$key.gz" | tr -d ' \n')" != 1f8b ]; then
        echo "Distribution mirror returned a non-image response: $key" >&2
        return 1
    fi
    if ! check_download "$work/$key.gz"; then
        echo "Published checksum mismatch ($key)" >&2
        return 2
    fi
    sha256sum "$work/$key.gz" | cut -d' ' -f1 > "$work/$key.sha"
    printf '%s: %s  %s\n' "$key" "$(cat "$work/$key.sha")" "$file"
}
receive publisher "$primary" & a=$!
receive sourceforge "$mirror" & b=$!
pa=0; pb=0
wait "$a" || pa=$?
wait "$b" || pb=$?
if [ "$pa" -eq 2 ] || [ "$pb" -eq 2 ]; then exit 1; fi
if [ "$pa" -eq 0 ] && [ "$pb" -eq 0 ]; then
    cmp "$work/publisher.sha" "$work/sourceforge.sha"
    selected=publisher
    verification='Publisher checksum and separate distribution copies matched.'
elif [ "$pa" -eq 0 ] || [ "$pb" -eq 0 ]; then
    if [ "$pa" -eq 0 ]; then selected=publisher; else selected=sourceforge; fi
    verification='Publisher checksum matched. The second distribution mirror was unavailable.'
else
    echo 'Neither distribution mirror supplied the pinned image.' >&2
    exit 1
fi
echo "$verification"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '%s firmware SHA-256: `%s`\n\n%s\n' "$file" "$(cat "$work/$selected.sha")" "$verification" >> "$GITHUB_STEP_SUMMARY"
fi
gzip -dc "$work/$selected.gz" > "$work/disk.img"
# Both devices use combined images, but the RK3568 and x86 partition layouts differ. Inspect
# sector-aligned squashfs v4 superblocks, then select only the actual iStoreOS root filesystem.
python3 - "$work/disk.img" >"$work/offsets" <<'PY'
import mmap
from pathlib import Path
import struct
import sys

with Path(sys.argv[1]).open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as disk:
    pos = disk.find(b'hsqs')
    while pos >= 0:
        if pos % 512 == 0 and pos + 96 <= len(disk):
            version = struct.unpack_from('<HH', disk, pos + 28)
            size, = struct.unpack_from('<Q', disk, pos + 40)
            if version == (4, 0) and 4096 < size <= len(disk) - pos:
                print(pos)
        pos = disk.find(b'hsqs', pos + 1)
PY
offset=
while read -r candidate; do
    if unsquashfs -o "$candidate" -cat "$work/disk.img" etc/openwrt_release >"$work/release" 2>/dev/null \
        && grep -iq 'istoreos' "$work/release" && grep -Fq "$expected_target" "$work/release"; then
        offset=$candidate
        break
    fi
done < "$work/offsets"
if [ -z "$offset" ]; then echo "No matching iStoreOS rootfs found in $file" >&2; exit 1; fi
cat "$work/release"
grep -Eq "DISTRIB_RELEASE='25[.]12[.]6'" "$work/release"
grep -Fq "DISTRIB_ARCH='$expected_arch'" "$work/release"
sudo unsquashfs -no-progress -o "$offset" -d "$work/rootfs" "$work/disk.img"
sudo tar -C "$work/rootfs" --numeric-owner -cpf "$work/rootfs.tar" .
image_id=$(docker import "$work/rootfs.tar")
echo "Validating installation, LuCI RPC, dependency loading, and removal on $board userspace"
docker run --rm --cap-add NET_ADMIN -v "$dist:/input:ro" \
    -v "$script_dir/test-router-install.sh:/test-router-install.sh:ro" \
    "$image_id" /bin/sh /test-router-install.sh 25.12
