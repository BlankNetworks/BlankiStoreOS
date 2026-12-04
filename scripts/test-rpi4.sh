#!/usr/bin/env bash
# Run on the SSH client. The router receives only the installer and test fixtures.
set -euo pipefail
if [[ $# != 1 || $1 == -* || $1 == *[[:space:]]* ]]; then
    echo 'Usage: bash scripts/test-rpi4.sh root@ROUTER' >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
umask 077
mkdir -p dist/hardware-reports
report=$(mktemp "$root/dist/hardware-reports/pi4.XXXXXX")
echo "Hardware test report: $report"
# BSD tar on macOS can otherwise include Apple metadata alongside the test files.
export COPYFILE_DISABLE=1
tar --format=ustar -czf - packaging/version scripts/install.sh scripts/test-rpi4-router.sh \
    tests/pi4_smoke.py tests/proxy_core_smoke.py tests/tor-client-linux.py \
    tests/pi4_isolated.py tests/test-wireguard-linux.sh tests/routing_linux.py |
    ssh -T -o ConnectTimeout=10 -o ServerAliveInterval=30 -- "$1" '
        set -eu
        umask 077
        stage=$(mktemp -d /tmp/blankvpn-hardware.XXXXXX)
        trap '\''rm -rf "$stage"'\'' EXIT
        trap '\''exit 1'\'' HUP INT TERM
        tar -xzf - -C "$stage"
        cd "$stage"
        sh scripts/test-rpi4-router.sh
    ' 2>&1 | tee "$report"
