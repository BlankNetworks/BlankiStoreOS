"""LuCI actions and service entry points for the iStoreOS port."""
import copy
import json
import os
import sys
import time
import uuid

import extras
import inventory
import proxies
import providers
import routing
import state
import updater

SAFE_SERVER = ("id","name","enabled","type","provider","core","protocol","host","port","kind","sources","country","lan_socks","location")
BASE = {"mode","coverage","interfaces","server","kill_switch","list_ids"}
DEVICE = {"bypass","name","enabled","interface","ip","ipv6","mac","mode","server","kill_switch","list_ids"}
LIST = {"name","domains","cidrs","server","enabled","builtin"}
GROUP = {"name","servers","enabled"}

def public_server(server):
    item = {k:server[k] for k in SAFE_SERVER if k in server}
    if server.get("kind") == "vpn":
        profile = server.get("private",{})
        for key in ("host","port"):
            if key in profile:
                item[key] = profile[key]
        if server.get("type") == "attached":
            item["device"] = profile.get("device","")
    return item

def public(fast=False):
    cfg = state.load()
    snapshot = state.read(state.RUN / "inventory.json", {})
    if not fast:
        interfaces, discovered = inventory.collect()
        snapshot = dict(interfaces=interfaces, discovered=discovered, **extras.status(cfg))
        state.save(state.RUN / "inventory.json", snapshot)
    return {**snapshot, "ok": True, "version": state.VERSION, "update":updater.status(),
            **{k:cfg[k] for k in ("enabled","network","tailscale_network","devices","groups")},
            "servers":[public_server(s) for s in cfg["servers"]],
            "lists":[{**{k:v for k,v in r.items() if k in ("id","name","server","enabled","builtin")},
                      "domain_count":len(r.get("domains",[])), "cidr_count":len(r.get("cidrs",[]))}
                     for r in cfg["lists"]],
            "subscriptions":proxies.public_subscriptions(cfg),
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
    for k in ("enabled","kill_switch","bypass"):
        if k in data and type(data[k]) is not bool:
            raise ValueError(k+" must be true or false")
    for k in ("domains","cidrs","interfaces","list_ids","servers"):
        if k in data:
            if k != "list_ids" or data[k] is not None:
                data[k] = strings(data[k])
    for k,v in data.items():
        if k not in ("enabled","kill_switch","bypass","domains","cidrs","interfaces","list_ids","servers"):
            if not isinstance(v,str) or len(v)>255:
                raise ValueError("Invalid "+k)
            data[k] = v.strip()
    if "name" in data and not data["name"]:
        raise ValueError("Enter a name")
    return data

def validate(cfg):
    exits = {s["id"]:s for s in cfg["servers"]}
    groups = {g["id"]:g for g in cfg["groups"]}
    if exits.keys() & groups.keys():
        raise ValueError("Duplicate exit ID")
    for group in groups.values():
        members = group.get("servers",[])
        if not members or any(m not in exits or exits[m].get("kind")=="tor" for m in members):
            raise ValueError("Groups require saved VPN or proxy servers. Remove group references before deleting a server.")
    for policy in [cfg["network"], cfg["tailscale_network"], *cfg["devices"], *cfg["lists"]]:
        target = policy.get("server")
        if target and target not in ("blocked","direct") and target not in exits and target not in groups:
            raise ValueError("A routing assignment uses this exit. Change the assignment before removing it.")
        if target in exits and exits[target].get("kind")=="tor" and "mode" in policy and policy.get("mode") in ("full","combined") and not policy.get("kill_switch"):
            raise ValueError("Enable the Kill Switch for Tor routing.")
    if sum(len(l.get("domains",[]))+len(l.get("cidrs",[])) for l in cfg["lists"]) > 250000:
        raise ValueError("The combined destination list exceeds 250,000 entries")
    routing.validate(extras.expand_lists(cfg))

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
    elif name in ("device_save","group_save","list_save"):
        key, allowed = {"device_save":("devices",DEVICE), "list_save":("lists",LIST),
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
        if row.get("list_ids") is None:
            row.pop("list_ids",None)
        return {"id":row["id"]}
    elif name in ("device_delete","group_delete","server_delete","list_delete"):
        rows = cfg[name.split("_")[0]+"s"]
        rows.remove(find(rows,args.get("id")))
    elif name == "inventory_refresh":
        state.save(state.RUN / "public.json",public())
    elif name == "server_delete_many":
        ids = set(strings(args.get("ids",[])))
        existing = {s["id"] for s in cfg["servers"]}
        if not ids or not ids.issubset(existing):
            raise ValueError("Select existing servers to remove")
        cfg["servers"] = [r for r in cfg["servers"] if r["id"] not in ids]
    elif name == "server_edit":
        find(cfg["servers"],args.get("id")).update(fields(args, {"name","enabled"}))
    elif name == "list_get":
        return {"list":find(cfg["lists"],args.get("id"))}
    elif name == "server_test":
        from supervisor import probe
        with state.lock("runtime"):
            return probe(cfg,args.get("id"))
    elif name.startswith("provider_") or name in ("vpn_import","vpn_attach"):
        return providers.action(cfg,name,args)
    elif name.startswith("proxy_"):
        if name == "proxy_test":
            with state.lock("runtime"):
                return proxies.action(cfg,name,args)
        return proxies.action(cfg,name,args)
    elif name in ("update_check","update_install","update_status"):
        return updater.action(cfg,name,args)
    elif name in extras.ACTIONS:
        return extras.action(cfg,name,args)
    else:
        raise ValueError("Unknown Blank VPN operation")
    return {}

def dispatch(name,args):
    if not isinstance(args,dict) or not isinstance(name,str):
        raise ValueError("Invalid action")
    with state.lock("settings"):
        cfg = state.load()
        extras.recover_private(cfg)
        old = copy.deepcopy(cfg)
        result = edit(cfg,name,args) or {}
        dirty = old != cfg
        force = name in ("apply","disable","china_update","proxy_tor","relay_save") or (dirty and name=="network_save")
        if dirty or force:
            validate(cfg)
            rev = uuid.uuid4().hex
            cfg["revision"] = rev
            state.save(state.ETC / "config.json",cfg)
            extras.recover_private(cfg)
            (state.private(state.RUN)/"reload").touch()
        state.save(state.RUN / "public.json", public(fast=True))
    if force or (dirty and cfg["enabled"]):
        deadline = time.monotonic()+150
        while time.monotonic()<deadline:
            rt = state.read(state.RUN/"runtime.json", {})
            if rt.get("revision")==rev:
                if rt.get("errors"):
                    raise ValueError("Settings saved. " + " ".join(rt["errors"])[:440])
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
