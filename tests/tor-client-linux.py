#!/usr/bin/env python3
"""Run inside a disposable loopback-only Linux network namespace as root."""
import os
from pathlib import Path
import pwd
import socket
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files/usr/lib/blankvpn"))
import proxy_runtime
import tor_client


def main():
    if os.getuid() != 0 or os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("Run as root in an isolated test network namespace.")
    ip = "10.188.1.1"
    subnet = "10.188.1.0/24"
    subprocess.run(["ip", "addr", "add", ip + "/24", "dev", "lo"], check=True)
    for user in (tor_client.USER, "debian-tor"):
        try:
            account = pwd.getpwnam(user)
            break
        except KeyError:
            continue
    else:
        raise RuntimeError("The native Tor service account is missing.")
    if not account.pw_uid or not account.pw_gid:
        raise RuntimeError("The Tor service account has root privileges.")
    for name in ("geoip", "geoip6"):
        if not (Path("/usr/share/tor") / name).is_file():
            raise RuntimeError("The installed tor-geoip package is missing " + name)
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        base.chmod(0o711)
        cfg = dict(id="tor-fixture", kind="tor", core="tor", country="ca", lan_socks=True)
        directory = base / "runtime"
        directory.mkdir(mode=0o700)
        with patch.object(tor_client, "DATA", base / "persistent" / "client"), \
             patch.object(tor_client, "CACHE", base / "volatile" / "cache"), \
             patch.object(tor_client, "USER", user), patch.object(tor_client, "lan", return_value=(ip, subnet)):
            try:
                # Surface native diagnostics if the generated Tor configuration is invalid.
                argv = tor_client.command(proxy_runtime._bin("tor"), directory,
                                          {"dns_port": 48521, "control_port": 48522}, cfg)
                subprocess.run([*argv, "--verify-config"], check=True)
                state = proxy_runtime._launch(cfg, directory, None)
                details = tor_client.details(state)
                assert isinstance(details["bootstrap"], int), details
                assert details["lan_host"] == ip
                for address in ("127.0.0.1", ip):
                    with socket.create_connection((address, tor_client.SOCKS), timeout=2) as conn:
                        conn.sendall(b"\x05\x01\x00")
                        assert conn.recv(2) == b"\x05\x00"
                config = (directory / "torrc").read_text()
                assert "ExitNodes {ca}" in config
                assert f"SocksPolicy accept 127.0.0.1,accept {subnet},reject *" in config
                print("Verified native Tor bootstrap control, private client state and both SOCKS listeners.")
            finally:
                proxy_runtime._clean(directory)


if __name__ == "__main__":
    main()
