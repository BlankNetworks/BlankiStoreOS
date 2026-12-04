"""Exercise the installed package with private kernel networks and disposable local peers."""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile

TESTS = Path(__file__).resolve().parent
SKIP = 77
CLONE_NEWNS = 0x00020000
CLONE_NEWPID = 0x20000000
CLONE_NEWNET = 0x40000000
MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18


class Unavailable(Exception):
    pass


def isolate():
    # OpenWrt can ship ip-full without a separate util-linux unshare executable.
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        raise Unavailable("requires root on the Linux router")
    try:
        import ctypes
    except ImportError as e:
        raise Unavailable("Python ctypes unavailable for namespace isolation") from e
    libc = ctypes.CDLL(None, use_errno=True)

    def checked(result, operation):
        if result != 0:
            raise Unavailable(f"{operation}: {os.strerror(ctypes.get_errno())}")

    def mount(source, dest, kind=None, flags=0, data=None):
        checked(libc.mount(source, os.fsencode(dest), kind, ctypes.c_ulong(flags), data), f"private mount {dest}")

    # Linux UAPI CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID. PID isolation is
    # used by the next fork. Its init exiting also reaps surviving test daemons.
    checked(libc.unshare(CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID), "mount, network and PID namespaces")
    mount(None, "/", flags=MS_PRIVATE | MS_REC)
    targets = {Path(path).resolve() for path in ("/run", "/var/run", "/etc/blankvpn") if Path(path).is_dir()}
    for path in sorted(targets):
        mount(b"tmpfs", path, b"tmpfs", data=b"mode=0755,size=2M")
    if Path("/dev/log").exists():
        mount(b"/dev/null", "/dev/log", flags=MS_BIND)
    return libc, mount


def scenario(name):
    required = {"wireguard": ("wg", "ping"), "openvpn": ("openvpn", "php8-cli", "ping"),
                "routing": ("nft", "curl", "dnsmasq", "sysctl")}
    for binary in ("ip", *required[name]):
        if not shutil.which(binary):
            raise Unavailable(f"missing test prerequisite {binary}")
    if name == "openvpn" and not Path("/dev/net/tun").exists():
        raise Unavailable("OpenVPN fixture requires /dev/net/tun")
    if name == "routing" and "nftset" not in subprocess.check_output(["dnsmasq", "--version"], text=True).split():
        raise Unavailable("installed dnsmasq lacks nftset required for domain Multi-Path")
    for cmd in (["ip", "netns", "add", "bv-preflight"],
                ["ip", "netns", "exec", "bv-preflight", "ip", "link", "set", "lo", "up"],
                ["ip", "netns", "del", "bv-preflight"],
                ["ip", "link", "add", "bvpeer1", "type", "veth", "peer", "name", "bvpeer2"],
                ["ip", "link", "del", "bvpeer1"]):
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode:
            raise Unavailable("kernel or ip utility lacks fixture support: " + result.stderr.strip())
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", BLANKVPN_TEST_LIB="/usr/lib/blankvpn",
               BLANKVPN_TEST_NFT="/usr/share/nftables.d")
    cmd = ([sys.executable, "-B", str(TESTS / "routing_linux.py")] if name == "routing" else
           ["sh", str(TESTS / "test-wireguard-linux.sh"), name])
    with tempfile.TemporaryDirectory(dir="/var/run", prefix="blankvpn-isolated-") as work:
        subprocess.run(cmd, env=dict(env, TMPDIR=work), timeout=145, check=True)
    return 0


def main(name):
    libc, mount = isolate()
    # The writer is held by the supervising SSH-side process. Check the pipe
    # after setting the death signal to cover parent exit between fork and prctl.
    import select
    reader, writer = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(writer)
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:  # PR_SET_PDEATHSIG
            raise Unavailable("cannot supervise the fixture PID namespace")
        if select.select([reader], [], [], 0)[0]:
            return 1
        os.close(reader)
        mount(b"proc", "/proc", b"proc")
        return scenario(name)
    os.close(reader)
    try:
        _, status = os.waitpid(pid, 0)
        return os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1
    finally:
        os.close(writer)


if __name__ == "__main__":
    if sys.argv[1:] not in (["wireguard"], ["openvpn"], ["routing"]):
        sys.exit("Usage: pi4_isolated.py wireguard|openvpn|routing")
    try:
        sys.exit(main(sys.argv[1]))
    except Unavailable as exc:
        print(f"SKIP {sys.argv[1]}: {exc}", flush=True)
        sys.exit(SKIP)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"FAIL {sys.argv[1]}: {exc}", flush=True)
        sys.exit(1)
