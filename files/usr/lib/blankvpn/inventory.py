"""Resolve logical networks, DHCP leases and neighbours without scanning clients."""
import json
import subprocess
import ipaddress
from pathlib import Path

def command(args):
    try:
        p = subprocess.run(args, capture_output=True, timeout=3, check=True)
        return json.loads(p.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}

def collect():
    interfaces = []
    by_device = {}
    subnets = []
    for row in command(["ubus", "call", "network.interface", "dump"]).get("interface", []):
        name = row.get("interface", "")
        device = row.get("l3_device") or row.get("device")
        if not name or not device or name == "loopback":
            continue
        addresses = []
        for ip in row.get("ipv4-address", []):
            try:
                subnet = ipaddress.ip_interface("%s/%s" % (ip["address"], ip["mask"]))
            except (KeyError, ValueError):
                continue
            addresses.append(str(subnet))
            subnets.append((subnet.network, name))
        for ip in row.get("ipv6-address", []):
            try:
                addresses.append(str(ipaddress.ip_interface("%s/%s" % (ip["address"], ip["mask"]))))
            except (KeyError, ValueError):
                continue
        interfaces.append({"name": name, "device": device, "addresses": addresses})
        by_device[device] = name
    hosts = {}
    # Match DHCP-only entries to the longest prefix if multiple LANs are configured.
    subnets.sort(key=lambda pair: -pair[0].prefixlen)
    try:
        leases = Path("/tmp/dhcp.leases").read_text(errors="replace").splitlines()
    except OSError:
        leases = []
    for line in leases:
        fields = line.split()
        if len(fields) < 4:
            continue
        _, mac, ip, hostname = fields[:4]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        network = next((n for net, n in subnets if addr in net), "")
        if network:
            hosts[(network, ip)] = {"interface": network, "ip": ip, "mac": mac,
                                    "name": "" if hostname == "*" else hostname}
    neighbours = command(["ip", "-j", "-4", "neigh", "show"])
    for n in neighbours if isinstance(neighbours, list) else ():
        device, ip, mac = n.get("dev"), n.get("dst"), n.get("lladdr")
        if device in by_device and ip and mac:
            network = by_device[device]
            hosts.setdefault((network, ip), {"name": "", "ip": ip, "mac": mac, "interface": network})
    return interfaces, list(hosts.values())
