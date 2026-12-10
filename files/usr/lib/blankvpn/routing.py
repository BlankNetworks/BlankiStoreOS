"""Linux policy routing for iStoreOS router clients."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile
import time

import state
from vpn_address import ipv4_dns

RUN = Path("/var/run/blankvpn/routing")
FORWARD = RUN.parent / "forward-blankvpn.nft"
ETC = Path("/etc/blankvpn")
LEARNED_CACHE = "learned-addresses.json"
MAX_CACHED_ADDRESSES = 8192
MAX_CACHED_PER_SET = 4096
MAX_CACHE_BYTES = 1048576
LEARNED_SET = re.compile(r"d[46]_[0-9a-f]{16}\Z")
TABLE = "blankvpn"
MASK = 0xff0000ff
TAG = 0xb6000000
PREF = 4100
TABLE_BASE = 36000
PROTO = "243"
EXIT_DNS_BASE = 30000  # One loopback-only listener per active exit slot and network scope.
DNS_BASE = 39300
MAX_RESOLVERS = 128
IFNAME = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
MODES = {"full", "multipath", "combined", "off", "blocked"}
STUN_PORTS = "3478, 5349, 19302-19309"
WAN_NAMES = {"wan", "wan6", "loopback", "lo"}
CHAINS = {
    "classify": "type filter hook prerouting priority -85; policy accept;",
    "dns": "type nat hook prerouting priority -105; policy accept;",
    "ingress_guard": "type filter hook input priority -5; policy accept;",
    "egress_guard": "type filter hook forward priority -5; policy accept;",
    "egress_nat": "type nat hook postrouting priority 95; policy accept;",
}


def command(args, *, check=True, data=None):
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=120)
    if check and result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or "command failed"
        raise RuntimeError(f"{args[0]}: {detail[:1200]}")
    return result


def atom(path, content):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as temp:
        temp.write(content)
        name = temp.name
    os.replace(name, path)


def iface(value):
    if not isinstance(value, str) or not IFNAME.fullmatch(value):
        raise ValueError("Invalid network interface name")
    return value


def suffix(value):
    name = value.strip().lower().removeprefix("*.").rstrip(".").encode("idna").decode("ascii")
    if not name or len(name) > 253 or not all(LABEL.fullmatch(p) for p in name.split(".")):
        raise ValueError(f"Invalid Multi-Path DNS suffix: {value[:80]}")
    return name


def networks(values):
    families = {4: [], 6: []}
    for value in values:
        block = ipaddress.ip_network(value, strict=False)
        families[block.version].append(block)
    return {f: list(ipaddress.collapse_addresses(v)) for f, v in families.items()}


def validate(cfg):
    seen = set()
    for g in cfg.get("lists", []):
        ident = g.get("id")
        if not isinstance(ident, str) or not ident or ident in seen:
            raise ValueError("Each Multi-Path list needs a unique ID")
        seen.add(ident)
        for d in g.get("domains", []):
            suffix(d)
        networks(g.get("cidrs", []))
    active_rules = []
    for ts, n in ((False, cfg.get("network", {})), (True, cfg.get("tailscale_network", {}))):
        if n.get("coverage", "devices") not in {"devices", "whole"}:
            raise ValueError("Unknown network coverage")
        for item in n.get("interfaces", []):
            if iface(item) in WAN_NAMES:
                raise ValueError("Choose a LAN or VLAN for Blank VPN coverage")
        active_rules.append((n, n.get("enabled", not ts) and n.get("coverage") == "whole"))
    default = cfg.get("default_connection", {"mode": "off"})
    active_rules.append((default, cfg.get("network", {}).get("enabled", False) and
        cfg.get("network", {}).get("coverage", "devices") == "devices"))
    if default.get("mode") == "multipath" and default.get("kill_switch"):
        raise ValueError("Choose a base server before enabling the default Kill Switch for Multi-Path")
    for r in cfg.get("devices", []):
        scope = "tailscale_network" if r.get("interface") == "tailscale0" else "network"
        if r.get("mode") != "inherit":
            active_rules.append((r, r.get("enabled", True) and cfg.get(scope, {}).get("enabled", scope == "network")))
        if iface(r.get("interface", "lan")) in WAN_NAMES:
            raise ValueError("Select a LAN, VLAN or Tailscale interface")
        if not any(r.get(k) for k in ("ip", "mac", "ipv6")):
            raise ValueError("Choose a source IP or MAC for each device")
        for k in ("ip", "ipv6"):
            if r.get(k):
                ipaddress.ip_address(r[k])
        if r.get("mac") and not re.fullmatch(r"(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}", r["mac"]):
            raise ValueError("Invalid device MAC address")
    for r, active in active_rules:
        if r.get("mode", "off") not in MODES:
            raise ValueError("Unknown Blank VPN routing mode")
        if cfg.get("enabled") and active and r.get("mode") in {"full", "combined"} and not r.get("server"):
            raise ValueError("Choose a base server for this routing mode")
        if set(r.get("list_ids", [])) - seen:
            raise ValueError("Routing policy references a missing Multi-Path list")


def ip_json(*args):
    return json.loads(command(["ip", "-j", *args]).stdout)


def environment(cfg):
    net = cfg.get("network", {})
    names = set(net.get("interfaces", ["lan"])) if net.get("enabled", True) else set()
    if cfg.get("tailscale_network", {}).get("enabled", False):
        names.add("tailscale0")
    uplinks = set()
    for family in ("-4", "-6"):
        for r in ip_json(family, "route", "show", "default"):
            uplinks.add(r.get("dev"))
            uplinks.update(hop.get("dev") for hop in r.get("nexthops", []))
    devs = {}
    for name in sorted(names):
        iface(name)
        if name == "tailscale0":
            devs[name] = name
            continue
        status = command(["ubus", "call", "network.interface." + name, "status"], check=False)
        state = json.loads(status.stdout) if status.returncode == 0 else {}
        dev = state.get("l3_device") or state.get("device")
        if not dev:
            raise ValueError(f"Cannot resolve OpenWrt interface {name}")
        zone_result = command(["fw4", "network", name], check=False)
        zone = zone_result.stdout.strip() if not zone_result.returncode else ""
        # Single-arm iStoreOS deployments legitimately reach their upstream
        # gateway through br-lan. Require an explicit LAN firewall zone there.
        if iface(dev) in WAN_NAMES or zone == "wan" or (dev in uplinks and zone != "lan"):
            raise ValueError(f"{name} is an uplink; select a client LAN or VLAN")
        devs[name] = dev
    local_devs = set(devs.values())
    # A client may reach a connected VLAN outside its selected coverage.
    # Keep router-local networks in the normal fw4 inter-zone policy.
    inventory = command(["ubus", "call", "network.interface", "dump"])
    for row in json.loads(inventory.stdout).get("interface", []):
        n = row.get("interface", "")
        d = row.get("l3_device") or row.get("device")
        if (not n or n in WAN_NAMES or not d or d in local_devs or d in uplinks or
                row.get("proto") not in ("static", "dhcp", "dhcpv6", "none")):
            continue
        zone = command(["fw4", "network", n], check=False)
        if zone.returncode == 0 and zone.stdout.strip() not in ("", "wan"):
            local_devs.add(d)
    local = []
    for link in ip_json("addr", "show"):
        if link["ifname"] in local_devs:
            for address in link.get("addr_info", []):
                if address.get("family") in ("inet", "inet6") and address.get("prefixlen"):
                    local.append(f"{address['local']}/{address['prefixlen']}")
    return devs, networks(local)


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()[:16]


def policies(cfg, devs):
    result = []
    devices = [r for r in cfg.get("devices", []) if r.get("enabled", True)]
    for ts, net in ((False, cfg.get("network", {})), (True, cfg.get("tailscale_network", {}))):
        if not net.get("enabled", not ts):
            continue
        names = ["tailscale0"] if ts else net.get("interfaces", ["lan"])
        names = [n for n in names if n in devs and (n == "tailscale0") == ts]
        whole = net.get("coverage", "devices") == "whole"
        for r in devices:
            name = r.get("interface", "lan")
            if name not in names:
                continue
            if r.get("mode") == "inherit":
                continue
            if whole and not (r.get("bypass") and not net.get("kill_switch") and net.get("mode") != "blocked"):
                continue
            rule = dict(r, mode="off") if whole else r
            if not whole and rule.get("torrent_mode"):
                rule = dict(rule, mode="full", kill_switch=True)
            if ts:
                rule = dict(rule, dns_scope="tailscale")
            selector = f'iifname "{devs[name]}"'
            if r.get("mac") and not ts:
                result.append((selector + " ether saddr " + r["mac"].lower(), rule))
            else:
                for k in ("ip", "ipv6"):
                    if r.get(k):
                        addr = ipaddress.ip_address(r[k])
                        fam = "ip" if addr.version == 4 else "ip6"
                        result.append((f"{selector} {fam} saddr {addr}", rule))
        if whole:
            rule = dict(net, dns_scope="tailscale") if ts else net
            result.extend((f'iifname "{devs[n]}"', rule) for n in names)
        else:
            for name in names:
                unknown6 = any(r.get("interface", "lan") == name and
                               (r.get("kill_switch") or r.get("mode") == "blocked") and
                               r.get("mode") not in ("off", "inherit") and not (r.get("mac") and not ts) and
                               not r.get("ipv6") and ":" not in (r.get("ip") or "") for r in devices)
                if unknown6:
                    result.append((f'iifname "{devs[name]}" meta nfproto ipv6', {"mode": "blocked"}))
            if not ts:
                default = cfg.get("default_connection", {"mode": "off"})
                if default.get("mode", "off") != "off":
                    result.extend((f'iifname "{devs[n]}"', default) for n in names)
    return result


def reset_saved_connections(before, after, action, result):
    """Retire only clients affected by a saved policy change after nft is active."""
    sources = set()
    device_action = action in {"device_save", "device_delete"}
    if device_action:
        ident = result.get("id") or result.get("deleted_id")
        for cfg in (before, after):
            for row in cfg.get("devices", []):
                if row.get("id") == ident:
                    sources.update(row.get(key) for key in ("ip", "ipv6") if row.get(key))
        if not sources:
            mac = next((row.get("mac") for cfg in (before, after) for row in cfg.get("devices", [])
                if row.get("id") == ident and row.get("mac")), None)
            if mac:
                snapshot = state.read(state.RUN / "inventory.json", {})
                sources.update(row.get("ip") for row in snapshot.get("discovered", [])
                    if row.get("mac", "").lower() == mac.lower() and row.get("ip"))
    else:
        scopes = ("network",) if action == "default_connection_save" else ("network", "tailscale_network")
        snapshot = state.read(state.RUN / "inventory.json", {})
        interfaces = {row.get("name"): row for row in snapshot.get("interfaces", [])}
        for cfg in (before, after):
            for scope in scopes:
                net = cfg.get(scope, {})
                if not net.get("enabled", False):
                    continue
                if scope == "tailscale_network":
                    sources.update(("100.64.0.0/10", "fd7a:115c:a1e0::/48"))
                    continue
                for name in net.get("interfaces", []):
                    row = interfaces.get(name, {})
                    for address in row.get("addresses", []):
                        try:
                            network = ipaddress.ip_interface(address).network
                        except ValueError:
                            continue
                        if (network.version == 4 and network.prefixlen >= 8) or (network.version == 6 and network.prefixlen >= 32):
                            sources.add(str(network))
    failed = []
    for source in sorted(sources):
        try:
            address = ipaddress.ip_network(source, strict=False)
        except ValueError:
            continue
        family = "ipv4" if address.version == 4 else "ipv6"
        response = command(["conntrack", "-D", "-f", family, "--orig-src", str(address)], check=False)
        if response.returncode not in (0, 1):
            failed.append(source)
    if failed:
        raise RuntimeError("Previous connections could not be reset for " + ", ".join(failed[:4]))
    for path in sorted(RUN.glob("dns-*.pid")):
        try:
            port = int(path.stem[4:])
        except ValueError:
            continue
        pid = process_id(port)
        if pid:
            # A HUP clears this managed dnsmasq cache without restarting DNS.
            os.kill(pid, signal.SIGHUP)
    return len(sources)


def uses_list(rule, group):
    if "list_ids" in rule and group["id"] not in rule["list_ids"]:
        return False
    mode = rule.get("mode")
    if group["server"] == "direct":
        return mode in ("full", "combined", "multipath") and not rule.get("kill_switch") and not rule.get("torrent_mode")
    return mode in ("combined", "multipath")


def relevant_lists(cfg, selectors):
    return [g for g in cfg.get("lists", []) if g.get("server") and g.get("enabled", True)
            and any(uses_list(r, g) for _, r in selectors)]


def list_data(items):
    groups = []
    for g in items:
        if g.get("enabled", True) and g.get("server"):
            domains = sorted(set(suffix(x) for x in g.get("domains", [])))
            # Keep DNS-learned addresses when only the selected exit changes.
            key = digest(g["id"] + "\0" + "\0".join(domains))
            groups.append(dict(g, key=key, domains=domains, nets=networks(g.get("cidrs", []))))
    return groups


def selected(rule, groups):
    choices = [g for g in groups if uses_list(rule, g) and
               not (rule.get("torrent_mode") and g["server"] == "direct")]
    choices.sort(key=lambda g: 0 if g.get("builtin") in ("youtube", "apple", "google", "netflix") and g["server"] != "direct"
                 else 1 if g["server"] == "direct" else 2)
    for i, a in enumerate(choices):
        for b in choices[i+1:]:
            if a["server"] == b["server"] or "direct" in (a["server"], b["server"]):
                continue
            for family in (4, 6):
                aa, bb = a["nets"][family], b["nets"][family]
                j = k = 0
                while j < len(aa) and k < len(bb):
                    if aa[j].overlaps(bb[k]):
                        raise ValueError("Overlapping Multi-Path IP lists select different exits")
                    if aa[j].broadcast_address < bb[k].network_address:
                        j += 1
                    else:
                        k += 1
    return choices


def exit_action(server, exits, slots, strict=True):
    if server == "direct":
        return "return"
    if server == "blocked":
        return "drop"
    if not exits.get(server, {}).get("ready"):
        return "drop" if strict else "return"
    mark = TAG | slots[server]
    return f"meta mark set (meta mark & 0x{~MASK & 0xffffffff:08x}) | 0x{mark:08x} return"


def dns_upstream(server, exits, fallback=False):
    if server == "direct":
        return "127.0.0.1#53"
    if not server or server == "blocked":
        return None
    end = exits.get(server, {})
    if not end.get("ready"):
        return "127.0.0.1#53" if fallback else None
    if "dns_port" in end:
        try:
            port = int(str(end["dns_port"]))
        except ValueError:
            return None
        return f"127.0.0.1#{port}" if 1024 <= port <= 65535 else None
    try:
        address = ipv4_dns(end.get("dns"))
    except ValueError:
        # A live exit without usable assigned DNS has no eligible resolver.
        return None
    return f"{address}@{iface(end['device'])}"


def dns_config(rule, choices, exits, slots, exit_resolvers):
    mode = rule.get("mode", "off")
    kill = rule.get("kill_switch", False)
    if mode in ("off", "blocked"):
        return None
    base = None
    if mode in ("full", "combined"):
        base = dns_upstream(rule.get("server"), exits, fallback=not kill)
    elif not kill:
        base = dns_upstream("direct", exits)
    # A cached policy reply would skip re-learning its addresses after the
    # firewall has rebuilt or expired an nft set. Query the scoped exit again.
    cache_size = 0 if any(g["domains"] for g in choices) else 256
    lines = ["no-resolv", "no-poll", "no-hosts", f"cache-size={cache_size}", "domain-needed",
             "filter-rr=64,65", "local=/localhost/", "local=/invalid/",
             "server=/lan/home.arpa/127.0.0.1#53"]
    if base:
        lines.append("server=" + base)
    seen = set()
    bypass = {domain for group in choices if group["server"] == "direct" for domain in group["domains"]}
    for group in choices:
        server = group["server"]
        if not group["domains"]:
            continue
        target = dns_upstream(server, exits)
        if target and server != "direct":
            # On Linux the tunnel's outbound interface and oif policy rule bind
            # native DNS to that exit. A proxy has its own core DNS socket.
            port = EXIT_DNS_BASE + slots[server] + (256 if rule.get("dns_scope") == "tailscale" else 0)
            identity = digest(json.dumps([server, target, exits[server].get("member")]))
            exit_conf = ("no-resolv\nno-poll\nno-hosts\ncache-size=0\n"
                         "bind-interfaces\nlisten-address=127.0.0.1\n"
                         f"# exit {identity} port {port}\nserver={target}\n")
            exit_resolvers[exit_conf] = port
            # Retire outstanding policy DNS queries when a group changes members.
            lines.append("# upstream " + identity)
            target = f"127.0.0.1#{port}"
        key = group["key"]
        # Batch suffixes to limit the router's RAM and flash I/O with the
        # China snapshot. dnsmasq accepts a slash-separated domain selector.
        batch, length = [], 0
        def flush():
            if not batch:
                return
            scope = "/" + "/".join(batch) + "/"
            lines.append("server=" + scope + (target or ""))
            lines.append(f"nftset={scope}4#inet#{TABLE}#d4_{key},6#inet#{TABLE}#d6_{key}")
        for domain in group["domains"]:
            if domain in seen:
                continue
            if server != "direct" and bypass:
                parent = domain
                while parent and parent not in bypass:
                    parent = parent.partition(".")[2]
                if parent:
                    continue
            seen.add(domain)
            if length + len(domain) + 1 > 440:
                flush()
                batch, length = [], 0
            batch.append(domain)
            length += len(domain) + 1
        flush()
    return "\n".join(lines) + "\n"


def set_lines(name, family, items, learned=False):
    kind = "ipv4_addr" if family == 4 else "ipv6_addr"
    options = "flags timeout; timeout 1d; size 262144;" if learned else "flags interval; auto-merge;"
    lines = [f"add set inet {TABLE} {name} {{ type {kind}; {options} }}"]
    if not learned:
        lines.append(f"flush set inet {TABLE} {name}")
        for i in range(0, len(items), 256):
            chunk = ", ".join(str(n) for n in items[i:i+256])
            lines.append(f"add element inet {TABLE} {name} {{ {chunk} }}")
    return lines


def render(cfg, exits, slots, devs, local, old_objects, migrations=None):
    selectors = policies(cfg, devs)
    groups = list_data(relevant_lists(cfg, selectors))
    migrations = migrations or {}
    lines = [f"add table inet {TABLE}"]
    for chain, kind in CHAINS.items():
        lines.extend([f"add chain inet {TABLE} {chain} {{ {kind} }}", f"flush chain inet {TABLE} {chain}"])

    def add(chain, expression):
        lines.append(f"add rule inet {TABLE} {chain} {expression}")

    for chain in old_objects.get("chain", set()) - CHAINS.keys():
        lines.append(f"flush chain inet {TABLE} {chain}")
        lines.append(f"delete chain inet {TABLE} {chain}")
    used = set()
    for family in (4, 6):
        if local[family]:
            name = "local" + str(family)
            used.add(name)
            lines.extend(set_lines(name, family, local[family]))
    for group in groups:
        for family in (4, 6):
            for prefix, entries in (("n", group["nets"][family]), ("d", group["domains"])):
                if entries:
                    name = f"{prefix}{family}_{group['key']}"
                    used.add(name)
                    lines.extend(set_lines(name, family, entries, prefix == "d"))
                    if prefix == "d":
                        for start in range(0, len(migrations.get(name, [])), 256):
                            addresses = ", ".join(f"{item[0]} timeout {item[1]}s"
                                                  if isinstance(item, tuple) else item
                                                  for item in migrations[name][start:start + 256])
                            lines.append(f"add element inet {TABLE} {name} {{ {addresses} }}")
    for name in old_objects.get("set", set()) - used:
        lines.append(f"delete set inet {TABLE} {name}")
    add("classify", "fib daddr type { local, broadcast, multicast } return")
    add("classify", "ip6 daddr fe80::/10 return")
    for family, ip in ((4, "ip"), (6, "ip6")):
        if local[family]:
            add("classify", f"{ip} daddr @local{family} return")
    resolvers = {}
    exit_resolvers = {}
    rules = {}
    for selector, r in selectors:
        raw = json.dumps([r.get("mode", "off"), r.get("server"), r.get("kill_switch", False),
                          r.get("list_ids"), r.get("dns_scope"), r.get("torrent_mode", False)])
        name = "p_" + digest(raw)
        if name not in rules:
            choices = selected(r, groups)
            mode = r.get("mode", "off")
            kill = r.get("kill_switch", False)
            conf = dns_config(r, choices, exits, slots, exit_resolvers)
            port = None
            if conf is not None:
                if conf not in resolvers:
                    if len(resolvers) >= MAX_RESOLVERS:
                        raise ValueError("Too many distinct DNS policies")
                    resolvers[conf] = DNS_BASE + len(resolvers)
                port = resolvers[conf]
            rules[name] = port
            lines.append(f"add chain inet {TABLE} {name}")
            if mode in ("full", "combined"):
                # ICE discovery must use the base exit even when a broad Google
                # or other direct list contains its STUN server address.
                target = r.get("server")
                action = exit_action(target, exits, slots, True)
                for proto in ("udp", "tcp"):
                    add(name, f"meta nfproto ipv4 {proto} dport {{ {STUN_PORTS} }} {action}")
                    add(name, f"meta nfproto ipv6 {proto} dport {{ {STUN_PORTS} }} drop")
            # Fixed streaming routes precede broad China bypass prefixes.
            # Other direct exceptions retain their existing priority.
            partitions = ([g for g in choices if g.get("builtin") in ("youtube", "apple", "google", "netflix") and g["server"] != "direct"],
                          [g for g in choices if g["server"] == "direct"],
                          [g for g in choices if g["server"] != "direct" and g.get("builtin") not in ("youtube", "apple", "google", "netflix")])
            for group_set in partitions:
                for prefix in ("n", "d"):
                    for group in group_set:
                        for family, ip in ((4, "ip"), (6, "ip6")):
                            setname = f"{prefix}{family}_{group['key']}"
                            if setname in used:
                                target = group["server"]
                                action = (exit_action(target, exits, slots) if family == 4 or
                                          target in ("direct", "blocked") else "drop")
                                add(name, f"{ip} daddr @{setname} {action}")
            if mode in ("full", "combined"):
                target = r.get("server")
                add(name, "meta nfproto ipv4 " + exit_action(target, exits, slots, kill))
                action6 = "drop" if kill or exits.get(target, {}).get("ready") else "return"
                add(name, "meta nfproto ipv6 " + action6)
            else:
                add(name, "drop" if mode == "blocked" or (mode == "multipath" and kill) else "return")
        add("classify", f"{selector} goto {name}")
        port = rules[name]
        add("ingress_guard", f"{selector} tcp dport 45950 " + ("drop" if r.get("mode") == "blocked" else "return"))
        for proto in ("udp", "tcp"):
            action = f"redirect to :{port}" if port else ("drop" if r.get("mode") == "blocked" else "return")
            add("dns", f"{selector} {proto} dport 53 {action}")
            original = f"{selector} meta l4proto {proto} ct original proto-dst 53"
            if port:
                add("ingress_guard", f"{original} {proto} dport {port} ct status dnat return")
            # Cached translations from before a policy switch must expire. An
            # original, unredirected DNS request may reach the normal router
            # resolver only when this selector explicitly bypasses the policy.
            if r.get("mode", "off") == "off":
                add("ingress_guard", f"{original} {proto} dport 53 return")
            add("ingress_guard", original + " drop")
    exit_ports = ", ".join(str(port) for port in sorted(exit_resolvers.values()))
    for proto in ("udp", "tcp"):
        if exit_ports:
            # Some routers permit route_localnet. Keep these private upstream
            # sockets local even if a LAN packet can target 127.0.0.1.
            add("ingress_guard", f'iifname != "lo" ip daddr 127.0.0.1 {proto} dport {{ {exit_ports} }} drop')
        p = f"{DNS_BASE}-{DNS_BASE + MAX_RESOLVERS - 1}"
        add("ingress_guard", f'{proto} dport {p} iifname != "lo" drop')
    forwards = []
    ingress = ", ".join(json.dumps(p) for p in sorted(set(devs.values())))
    for server, slot in sorted(slots.items()):
        end = exits.get(server, {})
        if not end.get("ready"):
            continue
        dev = iface(end["device"])
        check = f"meta mark & 0x{MASK:08x} == 0x{TAG | slot:08x}"
        add("egress_guard", f'{check} oifname != "{dev}" counter drop')
        add("egress_nat", f'meta nfproto ipv4 {check} oifname "{dev}" masquerade')
        if ingress:
            forwards.append(f'iifname {{ {ingress} }} oifname "{dev}" {check} accept comment "blankvpn egress"')
    if len(resolvers) + len(exit_resolvers) > MAX_RESOLVERS:
        raise ValueError("Too many active DNS policy and exit listeners")
    resolvers.update(exit_resolvers)
    return "\n".join(lines) + "\n", "\n".join(forwards) + "\n", resolvers


def table_objects():
    exists = command(["nft", "-j", "list", "tables"])
    tables = json.loads(exists.stdout)["nftables"]
    if not any(t.get("table", {}).get("family") == "inet" and t["table"]["name"] == TABLE for t in tables):
        return {}
    # The terse listing excludes potentially large learned address sets.
    state = json.loads(command(["nft", "-j", "-t", "list", "table", "inet", TABLE]).stdout)
    result = {"chain": set(), "set": set()}
    for item in state["nftables"]:
        for key in result:
            if key in item:
                result[key].add(item[key]["name"])
    return result


def _cache_entry(row, family, now):
    item = row.get("elem", row) if isinstance(row, dict) else row
    value = item.get("val") if isinstance(item, dict) else item
    try:
        address = ipaddress.ip_address(value)
    except (TypeError, ValueError):
        return None
    if address.version != family or not address.is_global:
        return None
    expires = row.get("expires") if isinstance(row, dict) else None
    if expires is None and isinstance(item, dict):
        expires = item.get("expires")
    # nft's JSON time values are milliseconds; an absent value gets the set's one-day limit.
    remaining = min(86400, int(expires / 1000)) if isinstance(expires, (int, float)) and not isinstance(expires, bool) else 86400
    return [str(address), now + remaining] if remaining > 0 else None


def _read_learned_cache():
    path = ETC / LEARNED_CACHE
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > MAX_CACHE_BYTES:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and data.get("version") == 1 and isinstance(data.get("sets"), dict) else {}
    except (OSError, ValueError, UnicodeError):
        return {}


def snapshot_learned():
    """Persist bounded active domain sets so clients with cached DNS survive a router restart."""
    names = sorted(name for name in table_objects().get("set", set()) if LEARNED_SET.fullmatch(name))
    if not names:
        return
    now = int(time.time())
    sets = {}
    remaining = MAX_CACHED_ADDRESSES
    for name in names:
        result = json.loads(command(["nft", "-j", "list", "set", "inet", TABLE, name]).stdout)
        rows = next((item["set"].get("elem", []) for item in result["nftables"]
                     if item.get("set", {}).get("name") == name), [])
        if not isinstance(rows, list) or len(rows) > MAX_CACHED_PER_SET or len(rows) > remaining:
            continue
        family = int(name[1])
        entries = [_cache_entry(row, family, now) for row in rows]
        sets[name] = [entry for entry in entries if entry is not None]
        remaining -= len(sets[name])
    saved = {"version": 1, "sets": sets}
    if len(json.dumps(saved, separators=(",", ":")).encode()) > MAX_CACHE_BYTES:
        return
    if _read_learned_cache() != saved:
        state.save(ETC / LEARNED_CACHE, saved)


def restored_learned(groups, old_objects, now=None):
    """Return only current service sets absent from this boot's firewall state."""
    now = int(time.time()) if now is None else now
    cache = _read_learned_cache().get("sets", {})
    remaining = MAX_CACHED_ADDRESSES
    restored = {}
    for group in groups:
        if not group["domains"]:
            continue
        for family in (4, 6):
            name = f"d{family}_{group['key']}"
            rows = cache.get(name, [])
            if name in old_objects.get("set", set()) or not isinstance(rows, list) or len(rows) > MAX_CACHED_PER_SET or len(rows) > remaining:
                continue
            entries = []
            for row in rows:
                if not isinstance(row, list) or len(row) != 2 or not isinstance(row[1], int) or isinstance(row[1], bool):
                    continue
                entry = _cache_entry(row[0], family, now)
                if entry is None:
                    continue
                seconds = min(86400, row[1] - now)
                if seconds > 0:
                    entries.append((entry[0], seconds))
            if entries:
                restored[name] = entries
                remaining -= len(entries)
    return restored


def legacy_learned(groups, old_objects):
    """Copy the prior release's exit-specific learned sets into stable sets."""
    known = old_objects.get("set", set())
    migrated = {}
    for group in groups:
        old_key = digest(group["id"] + "\0" + group["server"] + "\0" + "\0".join(group["domains"]))
        for family in (4, 6):
            dest = f"d{family}_{group['key']}"
            source = f"d{family}_{old_key}"
            if dest in known or source not in known:
                continue
            data = json.loads(command(["nft", "-j", "list", "set", "inet", TABLE, source]).stdout)
            rows = next((entry["set"].get("elem", []) for entry in data["nftables"]
                         if entry.get("set", {}).get("name") == source), None)
            if rows is None:
                raise RuntimeError("Cannot migrate a learned Multi-Path address set")
            addresses = []
            for row in rows:
                value = row.get("elem") if isinstance(row, dict) else row
                if isinstance(value, dict):
                    value = value.get("val")
                address = ipaddress.ip_address(value)
                if address.version != family:
                    raise ValueError("Invalid learned Multi-Path address family")
                addresses.append(str(address))
            migrated[dest] = addresses
    return migrated


def routes_from(slot):
    return ["ip", "-4", "route"], str(TABLE_BASE + slot)


def remove_route(slot):
    ip, table = routes_from(slot)
    command(ip + ["flush", "table", table, "proto", PROTO], check=False)
    args = ["ip", "-4", "rule", "del", "pref", str(PREF + slot), "table", table]
    # Only the exact priority/table pair allocated by this package.
    for _ in range(3):
        if command(args, check=False).returncode:
            break


def read_state():
    path = RUN / "slots.json"
    if path.exists():
        return json.loads(path.read_text())
    return {}


def allocate(active, previous):
    occupied = set(previous.values())
    available = iter(i for i in range(1, 255) if i not in occupied)
    slots = {}
    for key in sorted(active):
        slot = previous.get(key)
        if slot is None:
            slot = next(available, None)
        if slot is None:
            raise ValueError("Too many active Blank VPN exits")
        slots[key] = slot
    return slots


def number(value):
    return int(str(value), 0)


def check_slots(slots, previous):
    rules = ip_json("-4", "rule", "show")
    for slot in slots.values():
        ip, table = routes_from(slot)
        pref = PREF + slot
        for r in rules:
            if r.get("priority") != pref:
                continue
            if (str(r.get("table")) != table or slot not in previous.values() or
                    not (r.get("oif") or r.get("oifname") or
                         (number(r.get("fwmark", 0)) == TAG | slot and number(r.get("fwmask", 0)) == MASK))):
                raise ValueError(f"Routing rule priority {pref} is in use")
        if slot not in previous.values():
            occupied = command(ip + ["show", "table", table], check=False)
            if occupied.stdout.strip():
                raise ValueError("Routing table " + table + " is already in use")
    return rules


def install_routes(slots, exits, rules):
    for key, slot in slots.items():
        ip, table = routes_from(slot)
        pref = PREF + slot
        mark = f"0x{TAG | slot:x}/0x{MASK:x}"
        end = exits.get(key, {})
        old = [r for r in rules if r.get("priority") == pref]
        command(ip + ["replace", "unreachable", "default", "metric", "42760", "table", table, "proto", PROTO])
        if not any("fwmark" in r for r in old):
            command(["ip", "-4", "rule", "add", "pref", str(pref), "fwmark", mark, "table", table])
        dev = iface(end["device"]) if end.get("ready") else None
        for rule in old:
            old_dev = rule.get("oif") or rule.get("oifname")
            if old_dev and old_dev != dev:
                command(["ip", "-4", "rule", "del", "pref", str(pref), "oif", old_dev, "table", table])
        if dev:
            via = ["via", str(ipaddress.IPv4Address(end["gateway"]))] if end.get("gateway") else []
            command(ip + ["replace", "default", *via, "dev", dev, "metric", "5", "table", table, "proto", PROTO])
            if not any((r.get("oif") or r.get("oifname")) == dev for r in old):
                command(["ip", "-4", "rule", "add", "pref", str(pref), "oif", dev, "table", table])
        else:
            command(ip + ["del", "default", "metric", "5", "table", table, "proto", PROTO], check=False)


def process_id(port):
    pidfile = RUN / f"dns-{port}.pid"
    try:
        pid = int(pidfile.read_text())
        cmd = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        if (pid > 1 and Path(os.fsdecode(cmd[0])).name == "dnsmasq" and
                os.fsencode(f"--conf-file={RUN}/dns-{port}.conf") in cmd):
            return pid
    except (OSError, ValueError):
        pass
    return None


def stop_dns(port):
    pid = process_id(port)
    if pid:
        os.kill(pid, signal.SIGTERM)
        for _ in range(40):
            if process_id(port) is None:
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("Blank VPN DNS resolver did not stop")
    for ext in ("pid", "conf"):
        (RUN / f"dns-{port}.{ext}").unlink(missing_ok=True)


def prepare_dns(resolvers):
    desired = {}
    for conf, port in resolvers.items():
        value = f"port={port}\npid-file={RUN}/dns-{port}.pid\n" + conf
        desired[port] = value
        tmp = RUN / f"dns-{port}.test"
        atom(tmp, value)
        try:
            command(["dnsmasq", "--test", "--conf-file=" + str(tmp)])
        finally:
            tmp.unlink(missing_ok=True)
    return desired


def reconcile_dns(desired, start=True):
    current = {int(p.stem[4:]) for p in RUN.glob("dns-*.conf")}
    for port in sorted(current | desired.keys()):
        path = RUN / f"dns-{port}.conf"
        if port in current and port in desired and path.read_text() == desired[port] and process_id(port):
            continue
        stop_dns(port)
        if start and port in desired:
            atom(path, desired[port])
            command(["dnsmasq", "--conf-file=" + str(path)])
            if not process_id(port):
                raise RuntimeError("Blank VPN DNS resolver did not remain running")


def boot_rules(selectors):
    forward, local = [], []
    for selector, rule in selectors:
        mode = rule.get("mode", "off")
        # Unknown destination lists cannot be classified until DNS and the
        # live routes are ready. Fail closed for those policies during boot.
        strict = mode in ("multipath", "combined", "blocked") or (mode == "full" and rule.get("kill_switch"))
        verdict = "counter drop" if strict else "return"
        forward.append(f"{selector} {verdict}")
        for proto in ("udp", "tcp"):
            local.append(f"{selector} {proto} dport {{ 53, {DNS_BASE}-{DNS_BASE+MAX_RESOLVERS-1} }} {verdict}")
        local.append(f"{selector} tcp dport 45950 {verdict}")
    return {"forward": forward, "input": local}


def persist_guard(selectors):
    changed = False
    for role, rules in boot_rules(selectors).items():
        path = ETC / f"guard-{role}.nft"
        if not any("counter drop" in rule for rule in rules):
            if path.exists():
                path.unlink()
                changed = True
        else:
            value = "\n".join(rules) + "\n"
            if not path.exists() or path.read_text() != value:
                atom(path, value)
                changed = True
    return changed


def fw4_ready():
    return command(["nft", "get", "element", "inet", "fw4", "blankvpn_ready", "{", "ipv4", "}"],
                   check=False).returncode == 0


def set_forward(content, reload_if_missing=False):
    exists = FORWARD.exists()
    changed = (exists and FORWARD.read_text() != content) or (not exists and bool(content.strip()))
    missing = reload_if_missing and bool(content.strip()) and "blankvpn egress" not in command(
        ["nft", "list", "chain", "inet", "fw4", "forward"]).stdout
    if not changed and not missing:
        return
    if content.strip():
        atom(FORWARD, content)
    else:
        FORWARD.unlink(missing_ok=True)
    command(["fw4", "reload"])
    if content.strip() and "blankvpn egress" not in command(["nft", "list", "chain", "inet", "fw4", "forward"]).stdout:
        raise ValueError("Enable firewall4 auto_includes to forward traffic to Blank VPN exits")


def apply(cfg, exits):
    """Serialize with the parent daemon lock. A missing exit is considered offline."""
    if not cfg.get("enabled"):
        stop()
        return
    validate(cfg)
    if command(["nft","list","chain","inet","fw4","forward"], check=False).returncode:
        command(["fw4","reload"])
    fw = command(["nft", "list", "chain", "inet", "fw4", "forward"]).stdout
    if "flow add" in fw or "flow offload" in fw:
        raise ValueError("Turn off software and hardware flow offloading in Network → Firewall before enabling Blank VPN")
    RUN.mkdir(parents=True, exist_ok=True, mode=0o700)
    devs, local = environment(cfg)
    rules = policies(cfg, devs)
    active = {r.get("server") for _, r in rules if r.get("mode") in ("full", "combined")}
    active.update(g["server"] for g in relevant_lists(cfg, rules))
    active -= {None, "", "blocked", "direct"}
    prev = read_state()
    slots = allocate(active, prev)
    old_objects = table_objects()
    groups = list_data(relevant_lists(cfg, rules))
    migrations = legacy_learned(groups, old_objects)
    for name, rows in restored_learned(groups, old_objects).items():
        migrations.setdefault(name, rows)
    conf, forward, resolvers = render(cfg, exits, slots, devs, local, old_objects, migrations)
    if any("nftset=" in s for s in resolvers):
        options = command(["dnsmasq", "--version"]).stdout.split()
        if "nftset" not in options:
            raise ValueError("Domain-based Multi-Path requires an installed dnsmasq with nftset support (dnsmasq-full)")
    desired = prepare_dns(resolvers)
    command(["nft", "-c", "-f", "-"], data=conf)
    guard_changed = persist_guard(rules)
    if guard_changed or "blankvpn_boot_forward" not in fw:
        command(["fw4","reload"])
        check = command(["nft","list","chain","inet","fw4","forward"]).stdout
        if "blankvpn_boot_forward" not in check:
            raise ValueError("Enable firewall4 auto_includes for Blank VPN's startup guard")
    rpdb = check_slots(slots, prev)
    # Journal allocations before the first mutation. A failed or interrupted
    # transaction can resume or remove every rule it installed.
    atom(RUN / "slots.json", json.dumps({**prev, **slots}))
    install_routes(slots, exits, rpdb)
    leftovers = set(prev.values()) - set(slots.values())
    # Evict changed DNS listeners before the atomic firewall swap so a strict
    # policy never uses the previous resolver's upstream.
    reconcile_dns(desired, start=False)
    command(["nft", "-f", "-"], data=conf)
    set_forward(forward, reload_if_missing=True)
    reconcile_dns(desired)
    command(["nft", "add", "element", "inet", "fw4", "blankvpn_ready", "{", "ipv4,", "ipv6", "}"])
    for slot in leftovers:
        remove_route(slot)
    atom(RUN / "slots.json", json.dumps(slots))


def stop(keep_guard=False):
    # On shutdown/restart retain the saved guard and close its fw4 gate before
    # removing tunnels. Explicit disable/uninstall restores native forwarding.
    has_guard = any((ETC / f"guard-{role}.nft").exists() for role in ("forward","input"))
    if not RUN.exists() and not FORWARD.exists() and not has_guard:
        return
    if keep_guard and has_guard:
        command(["nft", "flush", "set", "inet", "fw4", "blankvpn_ready"], check=False)
    if not keep_guard and persist_guard([]):
        command(["fw4","reload"])
    reconcile_dns({})
    set_forward("")
    if table_objects():
        command(["nft", "delete", "table", "inet", TABLE])
    for slot in read_state().values():
        remove_route(slot)
    (RUN / "slots.json").unlink(missing_ok=True)
    try:
        RUN.rmdir()
    except OSError:
        pass


def intact():
    """Cheap supervisor check for firewall resets and unexpectedly stopped DNS workers."""
    if not fw4_ready() or command(["nft", "list", "chain", "inet", TABLE, "egress_guard"], check=False).returncode:
        return False
    if FORWARD.exists():
        fwd = command(["nft", "list", "chain", "inet", "fw4", "forward"], check=False)
        if "blankvpn egress" not in fwd.stdout:
            return False
    return all(process_id(int(p.stem[4:])) for p in RUN.glob("dns-*.conf"))
