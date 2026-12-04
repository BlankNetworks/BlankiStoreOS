"""Install a managed tunnel host address without adding a peer's subnet to main."""
import ipaddress
import json
import re
import subprocess


def ipv4_dns(value):
    items = value if isinstance(value, list) else [value]
    for item in items:
        if not isinstance(item, str):
            continue
        try:
            ip = ipaddress.ip_address(item)
        except ValueError:
            continue
        if ip.version == 4 and not (ip.is_multicast or ip.is_loopback or ip.is_unspecified or int(ip) == 2**32 - 1):
            return str(ip)
    raise ValueError("Enter an IPv4 DNS resolver reachable through the VPN.")


def set_address(dev, value):
    if not re.fullmatch(r"bv[0-9a-f]{12}", dev):
        raise ValueError("Invalid managed tunnel interface.")
    ip = ipaddress.ip_address(value)
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local or str(ip) == "255.255.255.255":
        raise ValueError("The VPN assigned an unusable tunnel address.")
    rows = json.loads(subprocess.run(["ip", "-j", "addr", "show"], check=True, text=True,
                                     capture_output=True, timeout=5).stdout)
    for row in rows:
        if row["ifname"] == dev or re.fullmatch(r"bv[0-9a-f]{12}", row["ifname"]):
            # Separate managed point-to-point exits may legitimately reuse one
            # provider-assigned address (Mullvad, NordLynx and Proton).
            continue
        for addr in row.get("addr_info", []):
            net = ipaddress.ip_network((addr["local"], addr["prefixlen"]), strict=False)
            if ip.version == net.version and ip in net:
                raise ValueError("The assigned tunnel address overlaps an existing router network.")
    prefix = "32" if ip.version == 4 else "128"
    subprocess.run(["ip", "addr", "replace", f"{ip}/{prefix}", "dev", dev, "noprefixroute"], check=True, timeout=5)
