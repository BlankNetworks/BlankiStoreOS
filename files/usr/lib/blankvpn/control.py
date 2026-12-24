"""LuCI actions and service entry points for the iStoreOS port."""
import copy
import json
import os
import sys
import time
import uuid

import extras
import inventory
import list_store
import proxies
import providers
import routing
import state
import updater

SAFE_SERVER = ("id","name","enabled","type","provider","core","protocol","host","port","kind","sources","country","lan_socks","location","dns_mode","dns_custom")
BASE = {"mode","coverage","interfaces","server","kill_switch","list_ids"}
DEVICE = {"bypass","name","enabled","interface","ip","ipv6","mac","mode","server","kill_switch","torrent_mode","list_ids"}
LIST = {"name","domains","cidrs","server","enabled","builtin","include","exclude"}
GROUP = {"name","servers","enabled"}

def public_server(server):
    item = {k:server[k] for k in SAFE_SERVER if k in server}
    if server.get("kind") == "proxy":
        config = server.get("config") if isinstance(server.get("config"), dict) else {}
        item["dns_auto_source"] = ("subscription" if server.get("auto_dns") and
                                   server.get("auto_dns_source") != "manual" else
                                   "proxy" if server.get("auto_dns") or
                                   config.get("dns") else "fallback")
    if (server.get("kind") == "proxy" and server.get("protocol") == "http" and
            isinstance(server.get("config"), dict) and server["config"].get("tls")):
        item["protocol"] = "https"
    if (server.get("kind") == "proxy" and item.get("protocol") in ("http", "https") and
            isinstance(server.get("host"), str) and server["host"].lower().endswith(".bringyour.com")):
        item["provider"] = "urnetwork"
    if item.get("provider") == "urnetwork" and server.get("kind") == "proxy":
        item["host"] = "Private endpoint"
    if server.get("kind") == "vpn":
        profile = server.get("private",{})
        for key in ("host","port"):
            if key in profile:
                item[key] = profile[key]
        if server.get("type") == "attached":
            item["device"] = profile.get("device","")
    return item

def list_summary(row, china, youtube=None, netflix=None):
    dn, cn, _ = list_store.stats(row)
    managed = (row.get("id"), row.get("builtin")) in (
        (list_store.CHINA_ID, "china"), (list_store.YOUTUBE_ID, "youtube"),
        (list_store.APPLE_ID, "apple"), (list_store.GOOGLE_ID, "google"))
    if managed:
        info = (youtube if row["id"] == list_store.YOUTUBE_ID else
                extras.static_info('apple') if row["id"] == list_store.APPLE_ID else
                extras.static_info('google') if row["id"] == list_store.GOOGLE_ID else china)
        info = info or {'domains': 0, 'ipv4': 0, 'ipv6': 0}
        dn, cn = info["domains"], info["ipv4"] + info["ipv6"]
    return {**{k: row[k] for k in ("id", "name", "builtin") if k in row},
            "enabled": row.get("enabled", True), "server": row.get("server", ""),
            "managed": managed, "domain_count": dn, "cidr_count": cn,
            "include_count": len(row.get("include", [])), "exclude_count": len(row.get("exclude", []))}


def public(fast=False):
    cfg = state.load()
    snapshot = state.read(state.RUN / "inventory.json", {})
    if not fast:
        interfaces, discovered = inventory.collect()
        snapshot = dict(interfaces=interfaces, discovered=discovered, **extras.status(cfg))
        state.save(state.RUN / "inventory.json", snapshot)
    china = extras.china_info()
    youtube = extras.youtube_info()
    netflix = extras.netflix_info()
    return {**snapshot, "china":china, "youtube":youtube, "netflix":netflix,
            "apple":extras.static_info('apple'), "google":extras.static_info('google'),
            "ok": True, "version": state.VERSION,
            "update":updater.status(), "tor_update":updater.tor_status(),
            **{k:cfg[k] for k in ("enabled","network","default_connection","tailscale_network","devices","groups")},
            "servers":[public_server(s) for s in cfg["servers"]],
            "lists":[list_summary(row, china, youtube, netflix) for row in list_store.displayed(cfg["lists"])],
            "subscriptions":proxies.public_subscriptions(cfg),
            "subscription_tunnel":cfg.get("subscription_tunnel", {"enabled":False,"id":""}),
            "runtime":state.read(state.RUN / "runtime.json", {"enabled":False,"exits":{},"errors":[]})}

def find(rows, key):
    row = next((r for r in rows if r.get("id") == key), None)
    if row is None:
        raise ValueError("The selected item no longer exists. Refresh the page.")
    return row

def strings(value, limit=50000):
    if not isinstance(value, list) or len(value)>limit or not all(isinstance(v,str) and len(v)<=1024 for v in value):
        raise ValueError("Invalid or oversized list")
    return list(dict.fromkeys(v.strip() for v in value if v.strip()))

def fields(args, allowed):
    data = {k:args[k] for k in allowed if k in args}
    for k in ("enabled","kill_switch","bypass","torrent_mode"):
        if k in data and type(data[k]) is not bool:
            raise ValueError(k+" must be true or false")
    for k in ("domains","cidrs","interfaces","list_ids","servers","include","exclude"):
        if k in data:
            if k != "list_ids" or data[k] is not None:
                data[k] = strings(data[k])
    for k,v in data.items():
        if k not in ("enabled","kill_switch","bypass","torrent_mode","domains","cidrs","interfaces","list_ids","servers","include","exclude"):
            if not isinstance(v,str) or len(v)>255:
                raise ValueError("Invalid "+k)
            data[k] = v.strip()
    if "name" in data and not data["name"]:
        raise ValueError("Enter a name")
    return data

def validate(cfg):
    exits = {s["id"]:s for s in cfg["servers"]}
    subscription_tunnel = cfg.get("subscription_tunnel", {})
    if subscription_tunnel.get("enabled") and (subscription_tunnel.get("id") not in exits or
            exits[subscription_tunnel["id"]].get("kind") not in ("vpn", "proxy")):
        raise ValueError("Choose another subscription tunnel or turn off Subscribe through tunnel before removing this server.")
    groups = {g["id"]:g for g in cfg["groups"]}
    if exits.keys() & groups.keys():
        raise ValueError("Duplicate exit ID")
    for group in groups.values():
        members = group.get("servers",[])
        if not members or any(m not in exits or exits[m].get("kind")=="tor" for m in members):
            raise ValueError("Groups require saved VPN or proxy servers. Remove group references before deleting a server.")
    for policy in [cfg["network"], cfg.get("default_connection", {"mode": "off"}),
                   cfg["tailscale_network"], *cfg["devices"], *cfg["lists"]]:
        target = policy.get("server")
        if target and target not in ("blocked","direct") and target not in exits and target not in groups:
            raise ValueError("A routing assignment uses this exit. Change the assignment before removing it.")
        if target in exits and exits[target].get("kind")=="tor" and "mode" in policy and policy.get("mode") in ("full","combined") and not policy.get("kill_switch"):
            raise ValueError("Enable the Kill Switch for Tor routing.")
    for rule in cfg["devices"]:
        if rule.get("torrent_mode") and (rule.get("mode") != "full" or not rule.get("server") or
                                         not rule.get("kill_switch") or rule.get("bypass")):
            raise ValueError("Torrent Mode requires All traffic through one server with Kill Switch enabled.")
    counts = [list_store.stats(row) for row in cfg["lists"]]
    for row in cfg["lists"]:
        if row.get("builtin"):
            for key in ("include", "exclude"):
                values = row.get(key, [])
                if values != list_store.normalize_managed_edits(values):
                    raise ValueError("A built-in Multi-Path edit contains invalid entries.")
    if sum(dn + cn for dn, cn, _ in counts) > list_store.MAX_TOTAL:
        raise ValueError("Custom Multi-Path lists exceed 250,000 total destinations.")
    # Blobs were checked before storing, and managed data on download. Validate the
    # identifiers of virtual and stored lists without expanding global snapshots.
    routing.validate(dict(cfg, lists=list_store.displayed(cfg["lists"])))

def edit_list(cfg, name, args, prepared=None):
    rows = cfg["lists"]
    ident = args.get("id")
    managed_id = ident in (list_store.CHINA_ID, list_store.YOUTUBE_ID, list_store.APPLE_ID, list_store.GOOGLE_ID)
    if managed_id and name not in ("list_destination", "list_get", "list_save"):
        raise ValueError("Built-in Multi-Path lists cannot be removed.")
    if managed_id and not any(row["id"] == ident for row in rows):
        rows.append({list_store.CHINA_ID: list_store.china_row,
                     list_store.YOUTUBE_ID: list_store.youtube_row,
                     list_store.APPLE_ID: list_store.apple_row,
                     list_store.GOOGLE_ID: list_store.google_row}[ident]())
    if name == "list_delete":
        row = find(rows, ident)
        for policy in (cfg["network"], cfg.get("default_connection", {}),
                       cfg["tailscale_network"], *cfg["devices"]):
            if ident in policy.get("list_ids", []):
                policy["list_ids"] = [key for key in policy["list_ids"] if key != ident]
        rows.remove(row)
        return {"id": ident}
    if name == "list_get":
        row = find(rows, ident)
        if args.get("overrides") and row.get("builtin"):
            return {"list": {**row, "include": row.get("include", []), "exclude": row.get("exclude", [])}}
        return {"list": extras.expand_lists({"lists": [row]})["lists"][0] if row.get("builtin") else
                list_store.content(row, state.ETC)}
    prior_bytes = sum(list_store.stats(r)[2] for r in rows) if name == "list_save" else 0
    row = find(rows, ident) if ident else {}
    previous = copy.deepcopy(row) if row else None
    if not ident and sum(r.get("id") not in (list_store.CHINA_ID, list_store.YOUTUBE_ID,
                                            list_store.APPLE_ID, list_store.GOOGLE_ID)
                         for r in rows) >= 16:
        raise ValueError("Remove a custom Multi-Path list before adding another (16 maximum).")
    if name == "list_destination":
        if not row or "server" not in args:
            raise ValueError("Choose a saved Multi-Path list and destination.")
        data = fields(args, {"server"})
    elif managed_id:
        data = fields(args, {"include", "exclude"})
        if "include" not in data or "exclude" not in data:
            raise ValueError("Send both added and excluded entries when editing a built-in list.")
        data["include"] = list_store.normalize_managed_edits(data["include"])
        data["exclude"] = list_store.normalize_managed_edits(data["exclude"])
    else:
        if "include" in args or "exclude" in args:
            raise ValueError("Use additions and exclusions only for a built-in Multi-Path list.")
        data = fields(args, LIST)
        if not data.get("name", row.get("name")):
            raise ValueError("Enter a name")
        if "builtin" in data and data["builtin"] not in ("", "china"):
            raise ValueError("Unknown managed source.")
        if prepared is None and ("domains" in data or "cidrs" in data):
            original = {} if "domains" in data and "cidrs" in data else list_store.content(row, state.ETC)
            prepared = list_store.normalize(data.get("domains", original.get("domains", [])),
                                            data.get("cidrs", original.get("cidrs", [])))
        if prepared is not None:
            for key in ("entries_ref", "entry_bytes", "domain_count", "cidr_count"):
                row.pop(key, None)
            data.update(prepared)
    if not row:
        row.update(id=uuid.uuid4().hex, enabled=True)
        rows.append(row)
    row.update(data)
    if name == "list_save" and sum(list_store.stats(r)[2] for r in rows) > max(list_store.MAX_TOTAL_BYTES, prior_bytes):
        raise ValueError("Custom Multi-Path lists exceed 32 MiB of total entries.")
    china = extras.china_info()
    youtube = extras.youtube_info()
    netflix = extras.netflix_info()
    if row.get("builtin") == "china" and row.get("server") and row.get("enabled", True) and not china["available"]:
        raise ValueError("Download China Rules before assigning a destination.")
    if row.get("builtin") == "youtube" and row.get("server") and row.get("enabled", True) and not youtube["available"]:
        raise ValueError("Download YouTube rules before assigning a destination.")
    if row.get("builtin") == "netflix" and row.get("server") and row.get("enabled", True) and not netflix["available"]:
        raise ValueError("Download Netflix rules before assigning a destination.")
    if not row.get("builtin") and not any(list_store.stats(row)[:2]):
        raise ValueError("Add at least one domain, IP address or CIDR.")
    if row.get("server") and row.get("enabled", True):
        # A destination-only switch can only introduce overlap with lists that
        # shared its old exit. Different-exit conflicts were checked earlier.
        narrow = name == "list_destination" and previous and previous.get("server") and \
            previous.get("enabled", True) and \
            (previous["server"] == "direct") == (row["server"] == "direct")
        competing = [r for r in rows if r.get("enabled", True) and r.get("server") and
                     (not narrow or r["id"] == row["id"] or
                      (previous["server"] != row["server"] and r["server"] == previous["server"]))]
        if len(competing) > 1:
            expanded = [dict(item) for item in extras.expand_lists({"lists": competing})["lists"]]
            if not narrow and previous and previous.get("server") == row.get("server") and previous.get("enabled", True):
                old = extras.expand_lists({"lists": [previous]})["lists"][0]
                current = find(expanded, row["id"])
                added_domains = set(current.get("domains", [])) - set(old.get("domains", []))
                added_cidrs = set(current.get("cidrs", [])) - set(old.get("cidrs", []))
                current["domains"] = sorted(added_domains)
                current["cidrs"] = sorted(added_cidrs)
            list_store.check_overlap(expanded, row["id"])
    return {"id": row["id"], "list": list_summary(row, china, youtube, netflix)}


def edit(cfg, name, args):
    if name == "apply":
        if not cfg["enabled"]:
            cfg["network"]["enabled"] = True
        cfg["enabled"] = True
    elif name == "disable":
        cfg["enabled"] = False
        cfg["network"]["enabled"] = False
        cfg["tailscale_network"]["enabled"] = False
    elif name == "network_save":
        tail = args.get("scope") == "tailscale"
        net = cfg["tailscale_network" if tail else "network"]
        net.update(fields(args, BASE))
        if net.get("list_ids") is None:
            net.pop("list_ids",None)
        if tail:
            net["interfaces"] = ["tailscale0"]
        if "enabled" in args:
            enabled = fields(args, {"enabled"})["enabled"]
            net["enabled"] = enabled
            cfg["enabled"] = cfg["network"].get("enabled",False) or cfg["tailscale_network"].get("enabled",False)
    elif name == "default_connection_save":
        if cfg["network"].get("coverage", "devices") != "devices":
            raise ValueError("Choose individual device coverage before setting a default connection.")
        cfg["default_connection"].update(fields(args, {"mode", "server", "kill_switch", "list_ids"}))
        if cfg["default_connection"].get("mode") in ("off", "blocked", "multipath"):
            cfg["default_connection"]["server"] = ""
        if cfg["default_connection"].get("mode") in ("off", "blocked"):
            cfg["default_connection"]["kill_switch"] = False
            cfg["default_connection"].pop("list_ids", None)
        if cfg["default_connection"].get("list_ids") is None:
            cfg["default_connection"].pop("list_ids", None)
    elif name in ("list_save","list_destination","list_get","list_delete"):
        return edit_list(cfg, name, args)
    elif name in ("device_save","group_save"):
        key, allowed = {"device_save":("devices",DEVICE),
                        "group_save":("groups",GROUP)}[name]
        data = fields(args, allowed)
        if args.get("id"):
            row = find(cfg[key], args["id"])
        else:
            row = {"id":uuid.uuid4().hex, "enabled":True}
            cfg[key].append(row)
        if key in ("groups","lists") and not data.get("name", row.get("name")):
            raise ValueError("Enter a name")
        row.update(data)
        if key == "devices" and row.get("mode") == "inherit":
            row.update(server="", kill_switch=False, torrent_mode=False, bypass=False)
            row.pop("list_ids", None)
        if key == "devices" and row.get("torrent_mode"):
            if row.get("mode") != "full" or not row.get("server") or row.get("bypass"):
                raise ValueError("Torrent Mode requires All traffic through one server or group.")
            row["kill_switch"] = True
        if row.get("list_ids") is None:
            row.pop("list_ids",None)
        return {"id":row["id"]}
    elif name in ("device_delete","group_delete","server_delete"):
        rows = cfg[name.split("_")[0]+"s"]
        rows.remove(find(rows,args.get("id")))
        if name == "device_delete":
            return {"deleted_id": args.get("id")}
    elif name == "inventory_refresh":
        state.save(state.RUN / state.PUBLIC_STATUS,public())
    elif name == "server_delete_many":
        ids = set(strings(args.get("ids",[])))
        existing = {s["id"] for s in cfg["servers"]}
        if not ids or not ids.issubset(existing):
            raise ValueError("Select existing servers to remove")
        cfg["servers"] = [r for r in cfg["servers"] if r["id"] not in ids]
    elif name == "server_edit":
        find(cfg["servers"],args.get("id")).update(fields(args, {"name","enabled"}))
    elif name == "server_test":
        from supervisor import probe
        with state.lock("runtime"):
            return probe(cfg,args.get("id"))
    elif name.startswith("provider_") or name.startswith("urnetwork_") or name in ("vpn_import","vpn_attach"):
        return providers.action(cfg,name,args)
    elif name.startswith("proxy_"):
        if name == "proxy_test":
            with state.lock("runtime"):
                return proxies.action(cfg,name,args)
        return proxies.action(cfg,name,args)
    elif name in ("china_update", "china_import", "youtube_update", "netflix_update", "apple_update", "google_update"):
        if name in ("apple_update", "google_update"):
            kind = name.split('_')[0]
            updated = extras.update_static(kind, cfg)
            ident = list_store.APPLE_ID if kind == 'apple' else list_store.GOOGLE_ID
            row = find(list_store.displayed(cfg["lists"]), ident)
            return {**updated, kind: updated, "list": list_summary(row, extras.china_info(), extras.youtube_info(), extras.netflix_info())}
        if name == "netflix_update":
            netflix = extras.update_netflix(cfg)
            row = find(list_store.displayed(cfg["lists"]), list_store.NETFLIX_ID)
            return {**netflix, "netflix":netflix,
                    "list":list_summary(row, extras.china_info(), extras.youtube_info(), netflix)}
        if name == "youtube_update":
            youtube = extras.update_youtube(cfg)
            row = find(list_store.displayed(cfg["lists"]), list_store.YOUTUBE_ID)
            return {**youtube, "youtube":youtube,
                    "list":list_summary(row, extras.china_info(), youtube, extras.netflix_info())}
        china = extras.update_china(cfg) if name == "china_update" else extras.import_china(cfg, args)
        row = find(list_store.displayed(cfg["lists"]), list_store.CHINA_ID)
        return {**china, "china":china,
                "list":list_summary(row, china, extras.youtube_info(), extras.netflix_info())}
    elif name in extras.ACTIONS:
        return extras.action(cfg,name,args)
    else:
        raise ValueError("Unknown Blank VPN operation")
    return {}

def dispatch(name,args):
    if not isinstance(args,dict) or not isinstance(name,str):
        raise ValueError("Invalid action")
    if name.startswith("urnetwork_host_"):
        import urnetwork_host
        with state.lock("urnetwork-host"):
            return urnetwork_host.action(name, args)
    if name == "router_address":
        return extras.router_address()
    if name in ("update_check", "update_install", "update_status",
                "tor_update_check", "tor_update_install", "tor_update_status"):
        # Release and feed requests have their own updater lock; do not hold the
        # settings lock while the router waits on a remote host or package feed.
        return updater.action({}, name, args)
    prepared = None
    if name == "list_save" and "domains" in args and "cidrs" in args:
        # Parsing large uploads does not need the router's settings lock. Reference
        # and overlap checks below still run against the latest committed state.
        prepared = list_store.normalize(strings(args["domains"]), strings(args["cidrs"]))
        args = {key: value for key, value in args.items() if key not in ("domains", "cidrs")}
    with state.lock("settings"):
        cfg = state.load()
        extras.recover_private(cfg)
        if name == "list_get":
            return edit_list(cfg, name, args)
        old = copy.deepcopy(cfg)
        result = (edit_list(cfg, name, args, prepared) if prepared is not None else edit(cfg,name,args)) or {}
        dirty = old != cfg
        # Saving an unassigned list is staging data. It must not rebuild the active
        # firewall, wait for a new runtime revision, or start unrelated VPN exits.
        list_change = name in ("list_save", "list_destination", "list_delete")
        assigned_change = list_change and cfg["enabled"] and any(
            row["id"] == result["id"] and row.get("server") and row.get("enabled", True)
            for config in (old, cfg) for row in config["lists"])
        reload_change = dirty and name != "proxy_subscription_tunnel" and (not list_change or assigned_change)
        active_china = name in ("china_update", "china_import", "youtube_update", "netflix_update", "apple_update", "google_update") and cfg.get("enabled") and any(
            row.get("builtin") == ("youtube" if name == "youtube_update" else
                                   "netflix" if name == "netflix_update" else
                                   "apple" if name == "apple_update" else
                                   "google" if name == "google_update" else "china") and
            row.get("server") and row.get("enabled", True) for row in cfg["lists"])
        force = active_china or name in ("apply","disable","proxy_tor","relay_save") or (dirty and name=="network_save")
        if dirty or force:
            validate(cfg)
            if reload_change or force:
                rev = uuid.uuid4().hex
                cfg["revision"] = rev
            cfg["lists"] = [list_store.compact(row, state.ETC) for row in cfg["lists"]]
            state.save(state.ETC / "config.json",cfg)
            list_store.prune(cfg["lists"], state.ETC)
            extras.recover_private(cfg)
            if reload_change or force:
                (state.private(state.RUN)/"reload").touch()
        state.save(state.RUN / state.PUBLIC_STATUS, public(fast=True))
    if force or (reload_change and cfg["enabled"]):
        deadline = time.monotonic()+150
        while time.monotonic()<deadline:
            rt = state.read(state.RUN/"runtime.json", {})
            if rt.get("revision")==rev:
                if rt.get("errors"):
                    raise ValueError("Settings saved. " + " ".join(rt["errors"])[:440])
                if dirty and name in {"device_save", "device_delete", "default_connection_save",
                                      "list_save", "list_destination", "list_delete", "network_save", "group_save", "group_delete"}:
                    try:
                        result["connections_reset"] = routing.reset_saved_connections(old, cfg, name, result)
                    except (OSError, RuntimeError) as error:
                        result["warning"] = str(error)[:240]
                return result
            time.sleep(.3)
        raise ValueError("Settings saved. The routing service has not confirmed this change yet.")
    return result

if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["worker"]:
        from transport import worker
        worker()
    elif sys.argv[1:] == ["health"]:
        import health
        health.monitor()
    elif sys.argv[1:] == ["supervisor"]:
        from supervisor import supervise
        supervise()
    else:
        sys.exit("Use the blankvpn init service or authenticated LuCI dashboard.")
