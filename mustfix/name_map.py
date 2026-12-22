#!/usr/bin/env python3

"""Learned software-name -> NVD product map (data/maps/name-map.json), and must-fix's own, shipped one.

The installation's map is filled in by Claude in a desktop session (the MCP tool remember_product) or by
hand (set, below), for names that search can't place, e.g. "FortiGate" -> cpe:2.3:o:fortinet:fortios.
The nightly Claude Code run only searches: it proposes mappings in its action plan, for an admin to
save, because a mapping changes every later check of its name. Every product ID is checked against
NVD's dictionary (the local index) before it's saved. must-fix also ships a short, hand-curated map of
its own (SHIPPED) for names whose NVD products search alone doesn't find; the installation's entry for
a name takes precedence over a shipped one. Used before search wherever names are resolved (nightly software list, MCP checks,
OpenWrt-style lists).

  python3 name_map.py search "<name>" [version]      ranked NVD products for a name
  python3 name_map.py set "<name>" <cpe> [<cpe>...]  save a mapping (IDs like cpe:2.3:o:fortinet:fortios)
  python3 name_map.py list | remove "<name>"         list shows the shipped entries too; remove only
                                                     removes the installation's
"""

from __future__ import annotations

import datetime as dt
import fcntl
import functools
import json
import os
import re
import sys
from pathlib import Path

# Make products.py, which sits next to this file, importable however it's started.

sys.path.insert(0, str(Path(__file__).resolve().parent))
import products  # noqa: E402

# The map file: {key: {"cpes": [product IDs], "by": who saved it, "date": "YYYY-MM-DD"}}. Writers take
# an exclusive lock on name-map.lock next to it; readers don't lock.
#
# SHIPPED is must-fix's own map, next to this file (in the image, /app/shipped-name-map.json): entries in
# the same form, by "must-fix", each with `why`, the evidence that search alone misses the name's
# products. It's part of must-fix, so it's read once per process (_shipped_map) and never written here:
# an installation that disagrees with an entry saves its own for the name, which takes precedence.

MAP = Path(os.environ.get("DATA_DIR", "/data")) / "maps" / "name-map.json"
SHIPPED = Path(__file__).resolve().parent / "shipped-name-map.json"

def key(name: str) -> str:

    """The map key for a software name: lower case, every run of characters other than letters,
    digits, '+', '.' and '#' turned into one space (so 'C++' and 'C#' stay distinct), trimmed."""

    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9+.#]+", " ", name.lower())).strip()

def load() -> dict:

    """The installation's whole map; empty when the file is missing or isn't valid JSON. set_mapping replaces the file
    in one rename, and so does remove, so a read always sees a complete map from before or after a
    change."""

    try:
        return json.loads(MAP.read_text())
    except (FileNotFoundError, ValueError):
        return {}

@functools.cache
def _shipped_map() -> dict:

    """must-fix's own map (SHIPPED), read once."""

    return json.loads(SHIPPED.read_text())

def get(name: str) -> dict | None:

    """The map entry for a software name: the installation's, or else must-fix's own (shipped), or None."""

    return load().get(key(name)) or _shipped_map().get(key(name))

def shipped(name: str) -> dict | None:

    """must-fix's own (shipped) entry for a software name, or None."""

    return _shipped_map().get(key(name))

def set_mapping(name: str, cpes: list[str], by: str) -> tuple[bool, str]:

    """Save which NVD products a software name refers to; returns (saved, message for the caller).

    Product IDs are cut to cpe:2.3:<part>:<vendor>:<product>, and each must be a product in the
    local NVD product index, so a mistyped or invented ID is refused. The map is read, updated and
    replaced (through a temporary file and a rename) while holding the lock, so concurrent writers,
    such as the MCP server's remember_product and this script's set, can't lose each other's entries
    or leave a partial file."""

    cpes = [":".join(c.strip().split(":")[:5]) for c in cpes if c.strip()]
    if not key(name) or not cpes:
        return False, "need a name and at least one product ID"
    if not products.ready():
        return False, "the NVD product index isn't built yet"
    bad = [c for c in cpes if not products.exists(c)]
    if bad:
        return False, f"not in NVD's product dictionary: {', '.join(bad)} (use search to find the right ID)"

    MAP.parent.mkdir(parents=True, exist_ok=True)
    with open(MAP.with_suffix(".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = load()
        data[key(name)] = {"cpes": cpes, "by": by, "date": dt.date.today().isoformat()}
        tmp = MAP.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1, sort_keys=True))
        os.replace(tmp, MAP)
    return True, f"saved: {key(name)!r} -> {', '.join(cpes)}"

def remove(name: str) -> bool:

    """Delete a name's entry from the installation's map; False if that map doesn't have it. A shipped
    entry can't be deleted (see shipped), only overridden with set_mapping. Holds the same lock as
    set_mapping and, like it, replaces the file through a temporary file and a rename."""

    MAP.parent.mkdir(parents=True, exist_ok=True)
    with open(MAP.with_suffix(".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = load()
        if data.pop(key(name), None) is None:
            return False
        tmp = MAP.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1, sort_keys=True))
        os.replace(tmp, MAP)
    return True

def main() -> int:

    """The command line (see the module docstring), used by people, and by scheduler.py's nightly
    Claude Code run, which may only search. search builds the NVD product index first if it's missing
    or more than a week old. set records NAME_MAP_BY as the author, 'by hand' by default. list gives the
    installation's entries, then the shipped ones it hasn't overridden, marked 'shipped'. Exit status
    2 for usage errors, 1 when set refuses a mapping."""

    a = sys.argv[1:]
    if not a or a[0] not in ("search", "set", "list", "remove"):
        print(__doc__)
        return 2

    if a[0] == "search" and len(a) >= 2:
        products.ensure_index()
        for r in products.search(a[1], a[2] if len(a) > 2 else "", limit=10):
            has = "" if len(a) < 3 else (" | has version" if r["has_version"] else " | version unknown")
            dep = f" | deprecated, now {r['replaced_by']}" if r["deprecated"] else ""
            print(f"{r['cpe']} | {r['title']} | {r['versions']} versions{has}{dep}")
        return 0

    if a[0] == "set" and len(a) >= 3:
        ok, msg = set_mapping(a[1], a[2:], os.environ.get("NAME_MAP_BY", "by hand"))
        print(msg)
        return 0 if ok else 1

    if a[0] == "list":
        own = load()
        for k, v in sorted(own.items()):
            print(f"{k} -> {', '.join(v['cpes'])}  ({v['by']}, {v['date']})")
        for k, v in sorted(_shipped_map().items()):
            if k not in own:
                print(f"{k} -> {', '.join(v['cpes'])}  ({v['by']}, {v['date']}, shipped)")
        return 0

    if a[0] == "remove" and len(a) >= 2:
        print("removed" if remove(a[1]) else "not found")
        return 0

    print(__doc__)
    return 2

if __name__ == "__main__":
    sys.exit(main())
