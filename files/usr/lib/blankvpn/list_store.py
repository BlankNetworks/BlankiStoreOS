"""Compact private storage for large custom Multi-Path domain and address lists."""
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import time

import routing

CHINA_ID = "030a8fd7-4a18-4a2b-9b82-a4e67c397102"
YOUTUBE_ID = "b8d4493f-1cf5-486d-92c5-c365ea3c7b13"
APPLE_ID = "fc9bf87f-ea37-4864-94ce-68e45752b660"
GOOGLE_ID = "e02b2e11-2bb6-4bbc-b30e-3df0f6d5c7c3"
NETFLIX_ID = "c86dbf82-a3ed-431d-a166-7c61f5dfa451"
MAX_COUNT = 50000
MAX_BYTES = 8 * 1024 * 1024
MAX_TOTAL = 250000
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_MANAGED_EDITS = 1000
MAX_MANAGED_EDIT_BYTES = 131072


class ListOverlapError(ValueError):
    def __init__(self, details):
        self.details = details
        super().__init__("A Multi-Path entry overlaps another routed list. Open Details to see the conflict.")


def china_row():
    return {"id": CHINA_ID, "name": "China Rules", "builtin": "china", "enabled": True, "server": ""}


def youtube_row():
    return {"id": YOUTUBE_ID, "name": "Youtube + (TV & Music)", "builtin": "youtube", "enabled": True, "server": ""}


def apple_row():
    return {"id": APPLE_ID, "name": "Apple", "builtin": "apple", "enabled": True, "server": ""}


def google_row():
    return {"id": GOOGLE_ID, "name": "Google", "builtin": "google", "enabled": True, "server": ""}


def netflix_row():
    return {"id": NETFLIX_ID, "name": "Netflix", "builtin": "netflix", "enabled": True, "server": ""}


def displayed(rows):
    by_id = {row["id"]: row for row in rows}
    managed = []
    for default in (china_row(), youtube_row(), apple_row(), google_row()):
        row = by_id.get(default["id"], {})
        managed.append({**default, **row, "id": default["id"], "name": default["name"],
                        "builtin": default["builtin"]})
    return managed + [row for row in rows if row["id"] not in (CHINA_ID, YOUTUBE_ID, APPLE_ID, GOOGLE_ID)]


def stats(row):
    if row.get("entries_ref"):
        return row["domain_count"], row["cidr_count"], row["entry_bytes"]
    domains, cidrs = row.get("domains", []), row.get("cidrs", [])
    return len(domains), len(cidrs), sum(len(s.encode()) + 1 for items in (domains, cidrs) for s in items)


def normalize(domains, cidrs):
    names = {}
    for item in domains:
        wildcard = item.startswith(("*.", "."))
        suffix = routing.suffix(item.removeprefix("."))
        if ("." not in suffix and (not wildcard or suffix in {"arpa", "example", "internal", "invalid", "local", "localhost", "onion", "test"})
                or suffix == "local" or suffix.endswith(".local") or suffix == "home.arpa" or suffix.endswith(".home.arpa")):
            raise ValueError("Use a public DNS name or wildcard suffix such as *.cn.")
        # Retain the user's wildcard notation on export. Both forms match subdomains.
        names.setdefault(suffix, ("*." if wildcard else "") + suffix)
    addresses = {}
    for item in cidrs:
        network = ipaddress.ip_network(item, strict=False)
        if not network.prefixlen:
            raise ValueError("A Multi-Path destination cannot be a default route.")
        addresses[str(network)] = None
    row = {"domains": list(names.values()), "cidrs": list(addresses)}
    dn, cn, size = stats(row)
    if dn + cn > MAX_COUNT or size > MAX_BYTES:
        raise ValueError("A Multi-Path list can contain up to 50,000 destinations and 8 MiB of entries.")
    return row


def normalize_managed_edits(values):
    """Store only user changes; repository snapshots remain the base list."""
    if not isinstance(values, list) or len(values) > MAX_MANAGED_EDITS or not all(isinstance(v, str) for v in values):
        raise ValueError("A built-in list can have up to 1,000 edited entries.")
    if sum(len(v.encode()) + 1 for v in values) > MAX_MANAGED_EDIT_BYTES:
        raise ValueError("Built-in list edits cannot exceed 128 KiB.")
    if not values:
        return []
    domains, cidrs = [], []
    for value in values:
        if "/" in value or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", value) or ":" in value:
            cidrs.append(value)
        else:
            domains.append(value)
    normalized = normalize(domains, cidrs)
    return normalized["domains"] + normalized["cidrs"]


def apply_managed_edits(row, domains, cidrs):
    removed = set(row.get("exclude", []))
    added = row.get("include", [])
    entries = dict.fromkeys([*domains, *cidrs, *added])
    effective = [value for value in entries if value not in removed]
    return {**row, "domains": [v for v in effective if "/" not in v],
            "cidrs": [v for v in effective if "/" in v]}


def check_overlap(rows, edited_id):
    """Check a newly assigned list against competing exits before committing it."""
    current = next(row for row in rows if row["id"] == edited_id)
    target = current.get("server")
    if not target or not current.get("enabled", True):
        return
    others = [row for row in rows if row["id"] != edited_id and row.get("enabled", True) and row.get("server")
              and row["server"] != target and (row["server"] == "direct") == (target == "direct")]
    if not others:
        return
    conflicts, seen = [], set()

    def record(kind, entry, other_entry, other_list):
        key = (kind, entry, other_entry, other_list)
        if key not in seen and len(conflicts) < 12:
            seen.add(key)
            conflicts.append({"kind": kind, "list": current.get("name", "This list"),
                              "entry": entry, "otherEntry": other_entry, "otherList": other_list})

    own = {routing.suffix(value): value for value in current.get("domains", [])}
    other = {}
    for row in others:
        for value in row.get("domains", []):
            other.setdefault(routing.suffix(value), (row.get("name", "Another list"), value))
    for name, entry in own.items():
        candidate = name
        while candidate:
            if candidate in other:
                other_list, other_entry = other[candidate]
                record("domain", entry, other_entry, other_list)
                break
            candidate = candidate.partition(".")[2]
        if len(conflicts) >= 12:
            break
    if len(conflicts) < 12:
        for name, (other_list, other_entry) in other.items():
            candidate = name
            while candidate:
                if candidate in own:
                    record("domain", own[candidate], other_entry, other_list)
                    break
                candidate = candidate.partition(".")[2]
            if len(conflicts) >= 12:
                break
    if len(conflicts) < 12:
        own_nets = routing.networks(current.get("cidrs", []))
        for row in others:
            other_nets = routing.networks(row.get("cidrs", []))
            for family in (4, 6):
                a = b = 0
                while a < len(own_nets[family]) and b < len(other_nets[family]):
                    x, y = own_nets[family][a], other_nets[family][b]
                    if x.overlaps(y):
                        record("IP range", str(x), str(y), row.get("name", "Another list"))
                        if len(conflicts) >= 12:
                            raise ListOverlapError(conflicts)
                    if x.broadcast_address < y.broadcast_address:
                        a += 1
                    else:
                        b += 1
    if conflicts:
        raise ListOverlapError(conflicts)


def _blob(root, digest):
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("Invalid saved Multi-Path list reference.")
    return Path(root) / "lists" / (digest + ".json.gz")


def content(row, root):
    if "entries_ref" not in row:
        return row
    path = _blob(root, row["entries_ref"])
    # JSON delimiters cost up to three extra bytes per entry beyond the text budget.
    limit = MAX_BYTES + 4 * MAX_COUNT + 1024
    try:
        if path.stat().st_size > limit + 65536:
            raise ValueError("Oversized saved list")
        with gzip.open(path, "rb") as stream:
            plain = stream.read(limit + 1)
        if len(plain) > limit or hashlib.sha256(plain).hexdigest() != row["entries_ref"]:
            raise ValueError("Checksum mismatch")
        values = json.loads(plain)
        full = {k: v for k, v in row.items() if k not in ("entries_ref", "domain_count", "cidr_count", "entry_bytes")}
        full.update(domains=values["domains"], cidrs=values["cidrs"])
        if stats(full) != stats(row):
            raise ValueError("Entry counts differ")
        return full
    except (OSError, EOFError, ValueError, TypeError, KeyError) as error:
        raise ValueError("A saved Multi-Path list is missing or damaged. Restore its settings backup.") from error


def compact(row, root):
    if row.get("entries_ref"):
        return row
    dn, cn, size = stats(row)
    if dn + cn <= 1000 and size <= 131072:
        return row
    # Older releases permitted 50,000 domains plus 50,000 addresses in one list.
    # Leave oversized legacy entries in their original representation until edited.
    if dn + cn > MAX_COUNT or size > MAX_BYTES:
        return row
    values = {k: row.get(k, []) for k in ("domains", "cidrs")}
    plain = json.dumps(values, separators=(",", ":"), ensure_ascii=False).encode()
    digest = hashlib.sha256(plain).hexdigest()
    path = _blob(root, digest)
    identical = False
    if path.is_file():
        try:
            with gzip.open(path, "rb") as source:
                identical = source.read(len(plain) + 1) == plain
        except (OSError, EOFError):
            pass
    # A verified backup also repairs a damaged blob with this same digest.
    if not identical:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if shutil.disk_usage(path.parent).free < 4 * 1024 * 1024 + 2 * len(plain):
            raise ValueError("Insufficient writable storage to save this Multi-Path list. Free space and retry; the previous list is intact.")
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
            try:
                temp.write(gzip.compress(plain, compresslevel=6, mtime=0))
                temp.flush()
                os.fsync(temp.fileno())
                temp.close()
                os.replace(temp.name, path)
                fd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            finally:
                Path(temp.name).unlink(missing_ok=True)
    return {**{k: v for k, v in row.items() if k not in values},
            "entries_ref": digest, "domain_count": dn, "cidr_count": cn, "entry_bytes": size}


def prune(rows, root):
    # A supervisor may still be reconciling the preceding configuration revision.
    keep = {row.get("entries_ref") for row in rows}
    for file in (Path(root) / "lists").glob("*.json.gz"):
        if file.name[:-8] not in keep and file.stat().st_mtime < time.time() - 24 * 3600:
            file.unlink(missing_ok=True)
