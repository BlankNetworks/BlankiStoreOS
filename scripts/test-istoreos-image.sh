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
        sha256=31257b5ee7b7129151e26a8f6521b68fe67f454c4ab8033847850827d615947e
        expected_target=x86/64
        expected_arch=x86_64
        ;;
    r5s)
        directory=r5s
        file="istoreos-$build-r5s-squashfs.img.gz"
        # https://site.istoreos.com/firmware/r5s/
        md5=7cb4fbd7788fe4decd859f978dfdbe2a
        sha256=274e4984b87e29ad569d1c7042db20d11a81338d87c3b65e6ebdc29b4bcac00c
        expected_target=rockchip/armv8
        expected_arch=aarch64_generic
        ;;
    rpi4)
        build=25.12.6-2026110611
        directory=rpi4
        file="istoreos-$build-raspberrypi-rpi4-squashfs.img.gz"
        # SHA-256 shown by the publisher's SourceForge project on this image's /download page.
        md5=
        sha256=f3a732a9eedc0ae821802515c6f5db88cdbcc4898a4e65ca5b7a0d5a31ce0194
        expected_target=bcm27xx/bcm2711
        expected_arch=aarch64_cortex-a72
        ;;
    *) echo "Expected x86_64, r5s, or rpi4" >&2; exit 2 ;;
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
cache="${ISTOREOS_IMAGE_CACHE:-$PWD/.cache/firmware/$board}"
mkdir -p "$cache"
check_image() {
    if [ -n "$md5" ]; then
        printf '%s  %s\n' "$md5" "$1" | md5sum --check --status || return 1
    fi
    printf '%s  %s\n' "$sha256" "$1" | sha256sum --check --status
}
receive() {
    key=$1
    echo "Retrieving $file from $key"
    # SourceForge can throttle the first selected region. Resume, never discard good bytes.
    for attempt in 1 2; do
        if curl --fail --silent --show-error --location --continue-at - --connect-timeout 15 \
            --max-time "$3" --speed-limit 8192 --speed-time 60 --proto '=https' --proto-redir '=https' \
            "$2" -o "$work/$key.gz"; then
            if [ "$(od -An -N2 -tx1 "$work/$key.gz" | tr -d ' \n')" != 1f8b ]; then return 1; fi
            if ! check_image "$work/$key.gz"; then
                echo "Firmware checksum mismatch ($key)" >&2; return 2
            fi
            sha256sum "$work/$key.gz" | cut -d' ' -f1 > "$work/$key.sha"
            printf '%s: %s  %s\n' "$key" "$(cat "$work/$key.sha")" "$file"
            return 0
        fi
    done
    return 1
}
if [ -f "$cache/$file" ] && check_image "$cache/$file"; then
    echo "Verified the cached device image."
else
    # An unavailable publisher host can fall back to its SourceForge distribution.
    pa=0
    receive publisher "$primary" 600 || pa=$?
    if [ "$pa" -eq 0 ]; then selected=publisher
    elif [ "$pa" -eq 1 ]; then receive sourceforge "$mirror" 600; selected=sourceforge
    else exit 1; fi
    mv "$work/$selected.gz" "$cache/$file"
fi
digest=$(sha256sum "$cache/$file" | cut -d' ' -f1)
printf '%s  %s\n' "$digest" "$file"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '%s firmware SHA-256: `%s`\n' "$file" "$digest" >> "$GITHUB_STEP_SUMMARY"
fi
# Vendor OTA metadata can follow the gzip member. Validate the member (including its CRC)
# through its end, then leave the verified firmware footer outside the decompressed disk.
python3 - "$cache/$file" "$work/disk.img" <<'PYTHON'
import sys
import zlib

with open(sys.argv[1], 'rb') as src, open(sys.argv[2], 'wb') as dst:
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    while not decoder.eof:
        block = src.read(1024 * 1024)
        if not block:
            raise SystemExit('Truncated gzip member in device image')
        while block and not decoder.eof:
            dst.write(decoder.decompress(block, 8 * 1024 * 1024))
            block = decoder.unconsumed_tail
    dst.write(decoder.flush())
PYTHON
# These devices use combined images with different partition layouts. Inspect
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
test_userspace() {
    set --
    if [ "$board" = rpi4 ]; then
        set -- -v "$script_dir/../tests:/blankvpn-tests:ro"
    fi
    docker run --rm --cap-add NET_ADMIN "$@" -v "$dist:/input:ro" \
        -v "$script_dir/test-router-install.sh:/test-router-install.sh:ro" \
        "$image_id" /bin/sh /test-router-install.sh 25.12
}
if test_userspace >"$work/install.log" 2>&1; then
    cat "$work/install.log"
else
    cat "$work/install.log" >&2
    # APK rejects a truncated dependency from a remote feed with both diagnostics.
    # A clean container refreshes indexes and starts over with all integrity checks on.
    if grep -q 'wget: exited with error' "$work/install.log" && grep -q 'ADB integrity error' "$work/install.log"; then
        echo 'Retrying a failed native package feed transfer in a clean device userspace.' >&2
        test_userspace
    else
        exit 1
    fi
fi
