#!/bin/sh
# Exercise genuine netfilter, NAT, RIPDB and DNS inside ephemeral network namespaces.
set -eu
python3 "$(dirname "$0")/routing_linux.py"
