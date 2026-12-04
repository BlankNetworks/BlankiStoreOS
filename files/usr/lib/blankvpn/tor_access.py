"""Keep optional Tailscale Tor SOCKS access private and owned by Blank VPN."""
import ipaddress
import json
import shutil
import subprocess

import tor_client

PORT = 19050


def _command(binary, *args, timeout=4):
    try:
        result = subprocess.run([binary, *args], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def _serve(binary):
    raw = _command(binary, "serve", "status", "--json")
    try:
        result = json.loads(raw) if raw is not None else None
    except (TypeError, ValueError):
        result = None
    return result if isinstance(result, dict) else None


def plan(serve, enabled, port=tor_client.SOCKS):
    tcp = serve.get("TCP")
    tunnel = serve.get("AllowFunnel")
    entry = tcp.get(str(PORT)) if isinstance(tcp, dict) else None
    target = entry.get("TCPForward") if isinstance(entry, dict) else ""
    owned = target == "127.0.0.1:%d" % port
    if isinstance(tunnel, dict) and tunnel.get(str(PORT)) and (enabled or owned):
        return "public"
    if not enabled:
        return "off" if owned else "none"
    if entry is not None:
        return "none" if owned else "conflict"
    return "on"


def status(enabled=False):
    result = {"installed": False, "host": "", "port": PORT, "enabled": False,
              "conflict": False, "message": "Tailscale is not installed."}
    binary = shutil.which("tailscale")
    if not binary:
        return result
    result["installed"] = True
    raw = _command(binary, "ip", "-4")
    if raw:
        try:
            address = ipaddress.IPv4Address(raw.splitlines()[0].strip())
            if address in ipaddress.IPv4Network("100.64.0.0/10"):
                result["host"] = str(address)
        except ValueError:
            pass
    serve = _serve(binary)
    if serve is None:
        result["message"] = "Tailscale Serve status is unavailable."
        return result
    choice = plan(serve, enabled)
    result["enabled"] = enabled and bool(result["host"]) and choice == "none"
    result["conflict"] = choice in ("conflict", "public")
    result["message"] = ("Enabled · tailnet only" if result["enabled"] else
                         "Port 19050 is assigned to another service or Funnel." if result["conflict"] else
                         "Tor access is disabled." if not enabled else
                         "Connecting or unavailable." if result["host"] else "Tailscale is not connected.")
    return result


def preflight():
    binary = shutil.which("tailscale")
    serve = _serve(binary) if binary else None
    if serve is not None and plan(serve, True) == "public":
        raise ValueError("Tailscale Funnel exposes port 19050 publicly. Disable Funnel before enabling Tor.")


def reconcile(enabled):
    binary = shutil.which("tailscale")
    if not binary:
        return
    serve = _serve(binary)
    if serve is None:
        return
    choice = plan(serve, enabled)
    if choice == "public":
        raise ValueError("Tailscale Funnel exposes Tor port 19050 publicly.")
    if choice == "off":
        if _command(binary, "serve", "--tcp=%d" % PORT, "off", timeout=10) is None:
            raise ValueError("Could not close the owned Tailscale Tor SOCKS forward.")
    elif choice == "on" and status(True)["host"]:
        if _command(binary, "serve", "--bg", "--tcp=%d" % PORT,
                    "tcp://127.0.0.1:%d" % tor_client.SOCKS, timeout=10) is None:
            raise ValueError("Could not enable tailnet-only Tor SOCKS access.")
