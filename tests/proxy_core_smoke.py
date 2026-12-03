"""Native CI smoke test for the complete Linux core bundle, using loopback fixtures."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files/usr/lib/blankvpn"))
import proxy_runtime as runtime

DEST = "192.0.2.68"
MARKER = b"blankvpn-local-upstream-fixture"


def read(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("Short SOCKS response")
        data.extend(chunk)
    return bytes(data)


def greeting(conn):
    ver, size = read(conn, 2)
    assert ver == 5 and 0 in read(conn, size)
    conn.sendall(b"\x05\x00")
    ver, op, _, atyp = read(conn, 4)
    assert ver == 5 and op == 1
    addr = {1: lambda: socket.inet_ntoa(read(conn, 4)),
            3: lambda: read(conn, read(conn, 1)[0]).decode(),
            4: lambda: socket.inet_ntop(socket.AF_INET6, read(conn, 16))}[atyp]()
    port = int.from_bytes(read(conn, 2), "big")
    assert (addr, port) == (DEST, 80), (addr, port)
    conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request as conn:
            conn.settimeout(5)
            greeting(conn)
            assert b"GET /" in conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + MARKER)


def local_request(port):
    with socket.create_connection(("127.0.0.1", port), timeout=8) as conn:
        conn.sendall(b"\x05\x01\x00")
        assert read(conn, 2) == b"\x05\x00"
        conn.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(DEST) + struct.pack("!H", 80))
        ver, code, _, atyp = read(conn, 4)
        assert ver == 5 and code == 0
        read(conn, {1: lambda: 4, 3: lambda: read(conn, 1)[0], 4: lambda: 16}[atyp]() + 2)
        conn.sendall(b"GET / HTTP/1.0\r\n\r\n")
        with conn.makefile("rb") as reader:
            assert MARKER in reader.read()


@contextmanager
def server():
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Upstream) as srv:
        srv.daemon_threads = True
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            yield srv.server_address[1]
        finally:
            srv.shutdown()
            thread.join()


def smoke(binary_dir):
    def binary(name):
        path = Path(binary_dir) / name
        if not path.is_file():
            raise ValueError("Missing smoke-test executable: %s" % name)
        return str(path.resolve())

    with server() as port, patch.object(runtime, "_bin", binary):
        for core, profile in (
                ("mihomo", {"type": "socks5", "server": "127.0.0.1", "port": port, "udp": False}),
                ("xray", {"protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": port}]}}),
                ("sing-box", {"type": "socks", "server": "127.0.0.1", "server_port": port, "version": "5"})):
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp) / "core"
                # Optionally exercise tun2socks in an isolated network namespace.
                device = "bvptest0" if os.getenv("BLANKVPN_TEST_TUN") == "1" else None
                record = dict(id=core, core=core, config=profile)
                try:
                    state = runtime._launch(record, work, device)
                    local_request(state["socks_port"])
                    if device:
                        subprocess.run(["ip", "route", "add", DEST + "/32", "dev", device], check=True)
                        with socket.create_connection((DEST, 80), timeout=10) as client:
                            client.sendall(b"GET / HTTP/1.0\r\n\r\n")
                            with client.makefile("rb") as reader:
                                assert MARKER in reader.read()
                    print("Passed %s loopback SOCKS forwarding and DNS listener%s" %
                          (core, " and TUN forwarding" if device else ""), flush=True)
                finally:
                    runtime._clean(work)


if __name__ == "__main__":
    smoke(Path(sys.argv[1]))
