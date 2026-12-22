#!/usr/bin/env python3

"""What each setting of a plug-in's merge (add, prefer, replace; see declared.py) would do to a sample package list,
so that the plug-in's author can choose one: how much the choice matters there; a summary of search's guesses beyond
the declared products, in three groups (GROUPS: an other name, usually another project; the same product name as a
declared one, possibly an older ID of the same software; named like the package), and how many of each every setting,
add included, still checks; which products prefer and replace would each stop checking, with NVD's titles and their
group; what looking the CVEs up would cost; only when asked (--cves), the same summary in CVEs and which CVEs each
setting would lose; and how to choose (HOW_TO_CHOOSE). It decides nothing.

  python3 plugin_compare.py <distribution> [<list file> | -] [--cves]

The list file defaults to the plug-in folder's sample list, /plugins/<distribution>/sample-list.txt; '-' reads it
from standard input. The scheduler's container is the one that sees the plug-in folder:

  docker exec must-fix-scheduler python3 /app/plugin_compare.py openwrt

Names are resolved by search alone, as on VulnCheck's free plan, and the installation's own name map is left out, as
on a new installation, because a plug-in's setting acts on every installation that uses it; must-fix's shipped map
still applies. So without --cves it makes no VulnCheck request. With --cves it looks the CVEs up once, for the
packages a setting changes, with add's products (a superset of the others'), and gives each setting the CVEs found
through a product it still checks. Exit status 2 for usage errors, 1 when the list can't be read, otherwise 0.

Python 3.10+ standard library only.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

# Make the other must-fix modules, which sit next to this file, importable however it's started.

sys.path.insert(0, str(Path(__file__).resolve().parent))
import checks  # noqa: E402
import declared  # noqa: E402
import exploitation  # noqa: E402
import name_map  # noqa: E402
import products  # noqa: E402
import software_list  # noqa: E402

# The settings compared with add, the default, and roughly how many VulnCheck requests looking up one product's
# CVEs takes (its dictionary entries or its CVEs, a page or two). GROUPS are the groups of search's guesses beyond
# the declared products (_group), from the least to the most likely to be the same software.

SETTINGS = ("prefer", "replace")
CALLS_PER_PRODUCT = 3
GROUPS = ("other name", "same product name as a declared one", "named like the package")

# What the output ends with: when to choose each setting, from what the output shows.

HOW_TO_CHOOSE = """How to choose, from the tables and lists above:
  add      checks every guess search makes, next to the declared products. Keep it if the "other name"
           products are the same software under another name, or if you can't tell: it never checks less than
           search alone, but it keeps checking namesakes, whose CVEs are false alarms.
  prefer   keeps the declared products and the guesses named like the package; the others count only when NVD
           lists the exact version. Choose it if the "other name" products are other projects (their titles
           show it), and if, with --cves, the "same product name as a declared one" products it drops lose no
           CVEs.
  replace  checks the declared products alone. Choose it only if search is wrong on this system even for the
           guesses named like the package, and the packagers declare a product for most packages.
  With --cves, the exploited CVEs only add finds through "other name" products are false alarms if those
  products are other projects, and real ones if they are the same software."""

def compare(distro: str, text: str, out=print, kev: dict | None = None) -> int:

    """Print, through `out`, what each setting would do to this package list from this distribution (see the
    module docstring); with `kev`, the KEV list, also the CVEs each would lose. Returns 0. While it runs,
    VULNCHECK_PAID is off and the installation's name map points at a file that doesn't exist; both are restored
    after."""

    paid, own_map = os.environ.get("VULNCHECK_PAID"), name_map.MAP
    os.environ["VULNCHECK_PAID"] = "false"
    name_map.MAP = Path(tempfile.mkdtemp()) / "name-map.json"
    try:
        _compare(distro, text, out, kev)
    finally:
        name_map.MAP = own_map
        if paid is None:
            os.environ.pop("VULNCHECK_PAID", None)
        else:
            os.environ["VULNCHECK_PAID"] = paid
    return 0

def _compare(distro: str, text: str, out, kev: dict | None) -> None:

    """compare's work."""

    # The packages checked by name, read as check_packages reads a list from this distribution. For each with a
    # declaration NVD has and no entry in the shipped name map (a mapped name is checked as mapped, whatever the
    # setting): what search finds, combined as each setting would combine it, and the products a check would then
    # look up.

    items = checks._upstream_items(checks.parse_package_text(text, declared.rules(distro)))
    rows, n_declared = [], 0
    for it in items:
        ids = declared.products_for(distro, it["name"])
        if not ids:
            continue
        n_declared += 1
        if name_map.get(it["name"]):
            continue
        found, how, _ = checks._resolve(it["name"], it["version"], False)
        answers = {s: checks._declared(distro, it["name"], (found, how), s) for s in ("add",) + SETTINGS}
        rows.append({"item": it, "ids": ids, "add": answers["add"][0],
                     "looked": {s: set(checks._looked_up(a[0], it["version"])) for s, a in answers.items()}})

    changed = {s: [r for r in rows if r["looked"][s] != r["looked"]["add"]] for s in SETTINGS}
    targets = [r for r in rows if any(r in changed[s] for s in SETTINGS)]
    cost = sum(len(r["looked"]["add"]) for r in targets)

    out(f"Sample: {len(text.splitlines())} lines, {len(items)} packages checked by name, {n_declared} with a "
        "declaration NVD has")
    out("Search alone, as on VulnCheck's free plan: with VULNCHECK_PAID, VulnCheck's identification can add guesses "
        "this doesn't show.")

    # With the KEV list, the CVEs of the packages a setting changes, looked up once with add's products: for each
    # (package, version), {CVE: (severity, the products it was found through)}.

    cves: dict[tuple, dict] = {}
    if kev is not None and targets:
        out(f"Looking up the CVEs of {cost} products (about {cost * CALLS_PER_PRODUCT} VulnCheck calls)...")
        found_rows, _ = software_list.scan_software_list([_item(r) for r in targets],
                                                         os.environ.get("VULNCHECK_API_TOKEN", ""))
        for x in found_rows:
            via = x["path"].removeprefix("via ").split(", ")
            cves.setdefault((x["pkg"], x["installed"]), {})[x["id"]] = (x["severity"], via)

    # The summary: of search's guesses beyond the declared products that add looks up, how many of each group every
    # setting still checks; with the CVEs, how many each finds (and how many are exploited) by the products they're
    # found through.

    counts = {s: {g: 0 for g in GROUPS} for s in ("add",) + SETTINGS}
    for r in rows:
        for b in r["looked"]["add"] - set(r["ids"]):
            g = _group(r["item"]["name"], r["ids"], b)
            for s in counts:
                counts[s][g] += b in r["looked"][s]
    mapped = n_declared - len(rows)
    out("")
    out(f"Search's guesses beyond the declared products, for the {len(rows)} packages with a declaration"
        + (f" (not counting {mapped} in must-fix's own name map, checked as mapped)" if mapped else "") + ":")
    out(" " * 18 + "".join(f"{g:>{len(g) + 3}}" for g in GROUPS))
    for s, c in counts.items():
        out(f"  {s + ' checks':<16}" + "".join(f"{c[g]:>{len(g) + 3}}" for g in GROUPS))
    if kev is not None:
        _cve_summary(targets, cves, kev, out)

    for s in SETTINGS:
        dropped = sum(len(r["looked"]["add"] - r["looked"][s]) for r in changed[s])
        out("")
        out(f"{s.capitalize()}: changes {len(changed[s])} of {n_declared} packages; stops checking {dropped} products")
        for r in changed[s]:
            it = r["item"]
            out(f"  {it['name']} {it['version']}")
            out("    keeps " + (", ".join(_named(b) for b in sorted(r["looked"][s])) or "nothing"))
            for b in sorted(r["looked"]["add"] - r["looked"][s]):
                out(f"    drops {_named(b)}{_signal(it['name'], r['ids'], b)}")
        if kev is not None:
            _lost(s, changed[s], targets, cves, kev, out)

    out("")
    if kev is None:
        out(f"--cves would look up {cost} products (about {cost * CALLS_PER_PRODUCT} VulnCheck calls)")
    out("One sample, from one machine: a setting can do otherwise on other machines' lists.")
    out("")
    out(HOW_TO_CHOOSE)

def _named(base: str) -> str:

    """A product as vendor:product with its title in NVD's index: 'mcmilk:7-zip-zstd "Mcmilk 7-Zip-zstd (7-Zip ZS)"'."""

    return f'{base.split(":", 3)[3]} "{products.title(base)}"'

def _signal(name: str, ids: dict, base: str) -> str:

    """A product's group (_group) as the detail lines label it: ' [other name]'."""

    return f" [{_group(name, ids, base)}]"

def _group(name: str, ids: dict, base: str) -> str:

    """The group of one of search's guesses for a package with declared products `ids`: 'same product name as a
    declared one' when a declared product has its product name under another vendor (possibly an older ID of the same
    software), 'named like the package' when products.named_exactly says so (only replace drops those), and
    otherwise 'other name', usually another project."""

    if any(p != base and p.split(":", 4)[4] == base.split(":", 4)[4] for p in ids):
        return GROUPS[1]
    return GROUPS[2] if products.named_exactly(name, base) else GROUPS[0]

def _cve_summary(targets: list[dict], cves: dict, kev: dict, out) -> None:

    """The summary in CVEs, for the packages a setting changes: for each setting, add included, how many CVEs it
    finds, as 'found (exploited)', by the products it finds each through: a declared product, or else the group
    most likely to be the same software among them (the last in GROUPS first)."""

    tally = {s: {g: [0, 0] for g in ("declared",) + GROUPS} for s in ("add",) + SETTINGS}
    for r in targets:
        for cve, (_, via) in cves.get((r["item"]["name"], r["item"]["version"]), {}).items():
            for s, t in tally.items():
                through = set(via) & r["looked"][s]
                if not through:
                    continue
                g = "declared" if through & set(r["ids"]) else max(
                    (_group(r["item"]["name"], r["ids"], b) for b in through), key=GROUPS.index)
                t[g][0] += 1
                t[g][1] += cve in kev
    out("")
    out(f"CVEs found (exploited) for the {len(targets)} packages a setting changes, by the products they're found "
        "through:")
    out(" " * 18 + "".join(f"{g:>{len(g) + 3}}" for g in ("declared",) + GROUPS))
    for s, t in tally.items():
        out(f"  {s + ' finds':<16}" + "".join(f"{f'{n} ({e})':>{len(g) + 3}}" for g, (n, e) in t.items()))

def _item(row: dict) -> dict:

    """The item scan_software_list checks for a package, as checks.resolve_items builds one, with add's products."""

    it, found = row["item"], row["add"]
    item = software_list.classify_software(it["name"], it["version"], found[0][0])
    item["refs"] = [(software_list.classify_software(it["name"], it["version"], b)["ref"], primary)
                    for b, primary in found]
    return item

def _lost(setting: str, changed: list[dict], targets: list[dict], cves: dict, kev: dict, out) -> None:

    """Print what a setting does to the CVEs of the packages either setting changes: how many add finds, how many it
    still finds (through a product it looks up), and each it loses, exploited ones marked, with the products it
    came through."""

    total = kept = 0
    lost = []
    for r in targets:
        key = (r["item"]["name"], r["item"]["version"])
        for cve, (severity, via) in sorted(cves.get(key, {}).items()):
            total += 1
            if set(via) & r["looked"][setting]:
                kept += 1
            else:
                lost.append((r["item"]["name"], cve, severity, via))
    out(f"  CVEs: {total} found with add, {kept} with {setting}; lost {len(lost)}, "
        f"{sum(c in kev for _, c, _, _ in lost)} exploited")
    for name, cve, severity, via in lost:
        out(f"    {name}  {cve}  {severity.lower()}{', EXPLOITED' if cve in kev else ''}  via "
            + ", ".join(_named(b) for b in via))

def main() -> int:

    """The command line (see the module docstring)."""

    args = [a for a in sys.argv[1:] if a != "--cves"]
    if not 1 <= len(args) <= 2 or not declared.NAME.fullmatch(args[0]):
        print(__doc__)
        return 2
    source = args[1] if len(args) == 2 else f"/plugins/{args[0]}/sample-list.txt"
    try:
        text = sys.stdin.read() if source == "-" else Path(source).read_text(errors="replace")
    except OSError as e:
        print(f"error: can't read the list: {e}", file=sys.stderr)
        return 1

    kev = None
    if "--cves" in sys.argv[1:]:
        kev, _ = exploitation.load_kev(Path(os.environ.get("DATA_DIR", "/data")) / "kev",
                                       os.environ.get("VULNCHECK_API_TOKEN", ""),
                                       float(os.environ.get("KEV_MAX_AGE_HOURS") or 12), lambda m: None)
    return compare(args[0], text, kev=kev)

if __name__ == "__main__":
    sys.exit(main())
