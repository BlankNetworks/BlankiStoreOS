"""Private asynchronous jobs and chunked messages for rpcd."""
import base64
import json
import os
import re
import time
import uuid
from state import PUBLIC_STATUS, RUN, private, read, save, lock
from list_store import ListOverlapError

CHUNK = 12288
MAX_SIZE = 48 * 1024 * 1024

def directory():
    return private(RUN / "jobs")

def path(token, suffix):
    if not isinstance(token, str) or not re.fullmatch("[a-f0-9]{32}", token):
        raise ValueError("Invalid request handle")
    return directory() / (token + "." + suffix)

def new():
    files = list(directory().iterdir())
    try:
        used = sum(p.stat().st_size for p in files)
    except FileNotFoundError:
        used = 0
    if len(files) > 512 or used > MAX_SIZE*2:
        raise ValueError("Temporary request storage is full")
    return uuid.uuid4().hex

def part(target, pos):
    size = target.stat().st_size
    if type(pos) is not int or not 0 <= pos <= size:
        raise ValueError("Invalid transfer offset")
    with target.open("rb") as handle:
        handle.seek(pos)
        block = handle.read(CHUNK)
    end = pos + len(block)
    return {"ok": True, "data": base64.b64encode(block).decode("ascii"), "next": end if end < size else -1}

def rpc(method, request):
    if method == "status":
        token = new()
        target = path(token, "public")
        try:
            os.link(RUN / PUBLIC_STATUS, target)
        except FileNotFoundError:
            # The supervisor may still be reconciling after install. Generate this
            # request using the installed code without replacing a newer snapshot.
            from control import public
            save(target, public(fast=True))
        result = dict(part(target, 0), token=token)
        if result["next"] < 0:
            target.unlink()
        return result
    if method == "read_part":
        return part(path(request["token"], "public"), request["offset"])
    if method != "action":
        raise ValueError("Unknown RPC method")
    name, args = request.get("name"), request.get("args", {})
    if not isinstance(args, dict) or not isinstance(name, str):
        raise ValueError("Invalid action")
    if name == "_poll":
        token = args["job"]
        result = path(token, "result")
        if result.exists():
            return part(result, args.get("offset", 0))
        if any(path(token, suffix).exists() for suffix in ("queued","running")):
            return {"ok": True, "pending": True}
        if result.exists():
            return part(result, args.get("offset", 0))
        raise ValueError("Request expired or interrupted. Refresh the dashboard.")
    if name == "_upload":
        start = args.get("offset", 0)
        block = base64.b64decode(args["data"], validate=True)
        if type(start) is not int or start < 0 or len(block) > CHUNK or start+len(block) > MAX_SIZE:
            raise ValueError("Invalid upload size")
        token = args.get("token") or new()
        with lock("upload"):
            with path(token,"upload").open("xb" if start == 0 else "r+b") as handle:
                if handle.seek(0, os.SEEK_END) != start:
                    raise ValueError("Out-of-order upload")
                handle.write(block)
        return {"ok": True, "token": token}
    if name == "_submit":
        token = args["token"]
        path(token,"upload").rename(path(token,"queued"))
    else:
        token = new()
        save(path(token,"queued"), {"name": name, "args": args})
    return {"ok": True, "job": token}

def cleanup():
    for p in directory().iterdir():
        try:
            if p.suffix not in (".running",".queued") and time.time()-p.stat().st_mtime > 900:
                p.unlink()
        except FileNotFoundError:
            pass

def worker():
    from control import dispatch
    for p in directory().glob("*.running"):
        save(p.with_suffix(".result"), {"ok": False, "error": "Request was interrupted. Check settings before retrying."})
        p.unlink()
    last = 0
    while True:
        if time.monotonic()-last > 60:
            cleanup()
            from proxies import queue_due
            try:
                queue_due()
            except (OSError, ValueError, KeyError):
                # The next sweep retries when space or settings become available.
                pass
            last = time.monotonic()
        jobs = sorted(directory().glob("*.queued"), key=lambda f:f.stat().st_mtime)
        if not jobs:
            time.sleep(.25)
            continue
        running = jobs[0].with_suffix(".running")
        jobs[0].rename(running)
        try:
            job = read(running)
            result = {"ok": True, **(dispatch(job["name"],job["args"]) or {})}
        except ListOverlapError as error:
            result = {"ok": False, "error": str(error), "overlap": error.details}
        except (ValueError, KeyError, RuntimeError, TypeError, OSError) as error:
            result = {"ok": False,"error": str(error)[:512]}
        except Exception:
            result = {"ok": False,"error":"Router operation failed unexpectedly."}
        save(running.with_suffix(".result"), result)
        running.unlink()
