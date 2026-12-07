"""Reconcile only assigned exits and keep fail-closed policies in place during startup."""
import hashlib
import json
import signal
import sys
import time
import providers
import proxies
import routing
import extras
import state
import tor_access

def backend(row):
    return providers if row["kind"] == "vpn" else proxies

def perform_test(cfg, row):
    started = time.monotonic()
    if row["kind"]=="vpn":
        result = providers.test(row)
    else:
        result = proxies.action(cfg,"proxy_test",{"id":row["id"]})
    if not result.get("ok",True):
        raise ValueError(result.get("error") or "Exit did not pass its test")
    return {**result,"id":row["id"],"name":row["name"],
            "latency_ms":result.get("latency_ms",round((time.monotonic()-started)*1000))}

def probe(cfg, ident):
    servers = {s["id"]:s for s in cfg["servers"]}
    if ident in servers:
        return perform_test(cfg,servers[ident])
    group = next((g for g in cfg["groups"] if g["id"]==ident),None)
    if not group:
        raise ValueError("Unknown exit")
    for member in group["servers"]:
        if servers[member].get("enabled",True):
            try:
                result = perform_test(cfg,servers[member])
                if result.get("reachable") is not False:
                    return result
            except (ValueError,OSError,RuntimeError):
                continue
    raise ValueError("No enabled member of this group passed its exit test")

def assignments(cfg):
    targets = set()
    for tail,net in ((False,cfg["network"]),(True,cfg["tailscale_network"])):
        if not net.get("enabled",not tail):
            continue
        names = ["tailscale0"] if tail else net.get("interfaces",[])
        policies = [net] if net.get("coverage")=="whole" else [
            d for d in cfg["devices"] if d.get("enabled",True) and d.get("interface","lan") in names]
        if not tail and net.get("coverage") != "whole" and cfg.get("default_connection", {}).get("mode") != "off":
            policies.append(cfg["default_connection"])
        for r in policies:
            mode = r.get("mode","off")
            if mode in ("full","combined"):
                targets.add(r.get("server"))
            if mode in ("combined","multipath"):
                selected = r.get("list_ids")
                targets.update(l.get("server") for l in cfg["lists"] if l.get("enabled",True)
                               and (selected is None or l["id"] in selected))
    return targets-{None,"","direct","blocked"}

def next_group_member(members, current, ready):
    """Keep a healthy member, then wrap through the saved failover order."""
    if not members:
        return None
    start = members.index(current) if current in members else 0
    for offset in range(len(members)):
        member = members[(start + offset) % len(members)]
        if member in ready:
            return member
    return None

def group_exits(cfg, targets, records, selected=None):
    answer = dict(records)
    selected = selected if selected is not None else {}
    import health
    proof = health.records()
    servers = {r["id"]:r for r in cfg["servers"]}
    for ident in targets:
        server = servers.get(ident, {})
        item = records.get(ident, {})
        if server.get("kind") == "proxy" and item.get("ready") and not health.eligible(server, proof.get(ident)):
            answer[ident] = dict(item, ready=False)
    for group in cfg["groups"]:
        if group["id"] not in targets or not group.get("enabled",True):
            continue
        ready = set()
        for ident in group["servers"]:
            item = records.get(ident,{})
            if item.get("ready") and health.eligible(servers[ident],proof.get(ident)):
                ready.add(ident)
        ident = next_group_member(group["servers"], selected.get(group["id"]), ready)
        if ident is not None:
            selected[group["id"]] = ident
            answer[group["id"]] = dict(records[ident],member=ident)
    return answer

def signature(cfg, exits):
    fields = ("ready","device","dns","dns_port","member","ipv6")
    rows = {k:{f:v[f] for f in fields if f in v} for k,v in exits.items()}
    body = json.dumps([cfg.get("revision"),rows],sort_keys=True).encode()
    return hashlib.sha256(body).hexdigest()

def reconcile(cfg, force=False):
    old = state.read(state.RUN/"runtime.json",{})
    ledger = state.read(state.RUN/"managed.json",{})
    revision = cfg.get("revision","")
    errors = []
    # Older saved Tor exits had a separate LAN checkbox. The new single
    # switch enables LAN access without rewriting private settings on upgrade.
    tor = {s["id"]:dict(s, lan_socks=True) for s in cfg["servers"] if s.get("kind")=="tor" and s.get("enabled",True)}
    if not cfg["enabled"]:
        if force or old.get("enabled"):
            routing.stop()
        for ident,row in ledger.items():
            if ident not in tor:
                backend(row).stop(row)
        state.save(state.RUN/"managed.json",tor)
        exits = {}
        for ident,row in tor.items():
            try:
                exits[ident] = proxies.start(row)
            except (ValueError,RuntimeError,OSError) as err:
                errors.append("Tor: "+str(err)[:200])
        try:
            tor_access.reconcile(any(row.get("lan_socks") and exits.get(ident, {}).get("ready") for ident, row in tor.items()))
        except (ValueError, OSError) as err:
            errors.append("Tor tailnet access: " + str(err)[:200])
        return {"enabled":False,"revision":revision,"exits":exits,"errors":errors}
    expanded = None
    targets = assignments(cfg)
    wanted = set(targets)
    for group in cfg["groups"]:
        if group["id"] in targets and group.get("enabled",True):
            wanted.update(group["servers"])
    rows = {s["id"]:s for s in cfg["servers"] if s["id"] in wanted and s.get("enabled",True)}
    rows.update(tor)
    current = {}
    for ident,row in rows.items():
        current[ident] = backend(row).status(row)
    selected = state.read(state.RUN/"group-selection.json", {})
    if not isinstance(selected, dict):
        selected = {}
    previous_selection = dict(selected)
    initial = group_exits(cfg,targets,current,selected)
    first = signature(cfg,initial)
    if force or first != old.get("signature") or not routing.intact():
        # Apply selectors before waiting on providers or cores. Offline exits have no WAN route for strict rules.
        expanded = extras.expand_lists(cfg)
        routing.apply(expanded,initial)
    # Journal intent before starting an external process so a restarted supervisor owns its cleanup.
    state.save(state.RUN/"managed.json",{**ledger,**rows})
    for ident,row in rows.items():
        try:
            current[ident] = backend(row).start(row)
        except (OSError,RuntimeError,ValueError) as error:
            current[ident] = {"ready":False}
            errors.append(row["name"] + ": " + str(error)[:200])
    try:
        tor_access.reconcile(any(row.get("lan_socks") and current.get(ident, {}).get("ready") for ident, row in tor.items()))
    except (ValueError, OSError) as err:
        errors.append("Tor tailnet access: " + str(err)[:200])
    exits = group_exits(cfg,targets,current,selected)
    final = signature(cfg,exits)
    if final!=first:
        routing.apply(expanded if expanded is not None else extras.expand_lists(cfg),exits)
    for ident,row in ledger.items():
        if ident not in rows:
            backend(row).stop(row)
    state.save(state.RUN/"managed.json",rows)
    if selected != previous_selection:
        state.save(state.RUN/"group-selection.json",selected)
    return {"enabled":True,"revision":revision,"exits":exits,"errors":errors,"signature":final}

running = True

def shutdown(*_):
    global running
    running = False

def supervise():
    from control import public
    signal.signal(signal.SIGTERM,shutdown)
    signal.signal(signal.SIGINT,shutdown)
    refresh = state.private(state.RUN)/"reload"
    last_discovery = -100
    last_reconcile = -100
    last_snapshot = -1000
    while running:
        force = refresh.exists() or last_reconcile < 0
        if force or time.monotonic()-last_reconcile >= 10:
            with state.lock("runtime"):
                cfg = state.load()
                try:
                    refresh.unlink(missing_ok=True)
                    rt = reconcile(cfg,force)
                except Exception as err:
                    rt = state.read(state.RUN/"runtime.json",{})
                    rt.update(revision=cfg.get("revision",""), errors=[str(err)[:480]],signature="")
                try:
                    import relay
                    relay.reconcile(cfg)
                except Exception as err:
                    rt.setdefault("errors",[]).append("Tor relay: "+str(err)[:200])
                state.save(state.RUN/"runtime.json",rt)
            now = time.monotonic()
            if cfg.get("enabled") and rt.get("enabled") and (force or now-last_snapshot >= 600):
                try:
                    routing.snapshot_learned()
                except (OSError, RuntimeError, ValueError) as err:
                    print("Learned destination snapshot failed: " + str(err)[:200], file=sys.stderr, flush=True)
                last_snapshot = now
            discover = now-last_discovery>30 or force
            try:
                state.save(state.RUN / state.PUBLIC_STATUS,public(fast=not discover))
                if discover:
                    last_discovery = now
            except Exception as err:
                print("Status refresh failed: "+type(err).__name__,file=sys.stderr,flush=True)
            last_reconcile = now
        time.sleep(.4)
    # An explicit service stop removes all owned data-plane state. procd restarts crashes.
    with state.lock("runtime"):
        cfg = state.load()
        import relay
        try:
            if cfg.get("enabled"):
                try:
                    routing.snapshot_learned()
                except (OSError, RuntimeError, ValueError) as err:
                    print("Learned destination shutdown snapshot failed: " + str(err)[:200], file=sys.stderr, flush=True)
            routing.stop(keep_guard=cfg.get("enabled",False))
        finally:
            try:
                relay.stop()
            finally:
                for row in state.read(state.RUN/"managed.json",{}).values():
                    backend(row).stop(row)
                state.save(state.RUN/"managed.json",{})
                state.save(state.RUN/"runtime.json",{"enabled":False,"exits":{},"errors":[]})
