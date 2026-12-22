"""Report building and Markdown rendering: findings grouped into actions and sorted into lists (must
fix, exploited with no fix yet, likely to be exploited, critical with a fix, every other CVE, and apart
from them the uncertain identifications and the advisories that name an exploited CVE), rendered per
host and for a whole run of must_fix.py.

Terms used in this module:
- finding (row): one CVE affecting one package or product, a dict with inventory.ROW_FIELDS' keys
- action: a group of findings that one update fixes (one set of packages, or one product and version)

Python 3.10+ standard library only.
"""

from __future__ import annotations

import datetime as dt
import os
import re

import core
import exploitation
import vulncheck

# SEVERITY_RANK orders severities for sorting. MAX_OTHER_CVES caps the list of every other CVE
# (build_host_report's include_all), so that a report stays within what an MCP client accepts (Claude
# Code: 200,000 characters).

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
MAX_OTHER_CVES = 250

# A CVE linked to ransomware leads the free order only when it has an exploitation report in the RECENT_DAYS days
# up to today(), because a ransomware link without such a recent report predicts fewer attacks in the next 90 days
# than no link at all.

RECENT_DAYS = 90

def today() -> str:

    """Today's date in UTC, 'YYYY-MM-DD', from which the order counts RECENT_DAYS back. A test on frozen data
    replaces this function to pin the day."""

    return dt.datetime.now(dt.timezone.utc).date().isoformat()

# Notes shown under a host's must-fix table for the groups they apply to (set in _group_findings).

SNAP_NOTE = ("Ubuntu replaced this package with a Snap, so its 'fixed' version is the Snap transition "
             "package. If it was installed from another repository and is up to date, this is likely "
             "a false positive.")
PRODUCT_NOTE = ("Matched by product name and version in NVD. Fixed versions come from NVD's affected "
                "version ranges or, where those give none, the vendor's own data in the CVE record; neither "
                "always gives one: confirm the update in the vendor's advisory.")

# What the short words of the exploitation evidence, in the tags and the Exploitation column, mean, for each kind
# of VulnCheck data a host report uses (its vulncheck_data). A report shows the line once, under the line saying
# what "must fix" means, when it lists an exploited CVE (evidence_note).

EVIDENCE_NOTES = {
    "free": ('_"Seen by canaries": VulnCheck\'s decoy systems caught attacks on it; "N reports": reports of attacks in '
             'the wild; "Metasploit", "Nuclei": ready-to-run attack code is free to download._'),
    "paid": ('_"Seen by canaries": VulnCheck\'s decoy systems caught attacks on it; "N reports": reports of attacks in '
             'the wild; "Metasploit", "Nuclei": ready-to-run attack code is free to download; "weaponised": an exploit '
             'ready to use as an attack tool; "commercial": one is sold._'),
}

def upgrade_target(installed: str, fixed_values: list[str]) -> str:

    """Smallest version that fixes every CVE: for each CVE take its closest fix above the installed
    version (Trivy lists one fix per release line, e.g. '2.15.0, 2.12.2, 2.3.1'), then the highest.

    A CVE whose fixes are all at or below the installed version contributes its highest fix. Returns
    '' when no CVE has a fix. A 'v' before a version's first digit (v1.18.2, as Trivy gives the Go
    version of a Go program) is left out of the comparison: core.vkey sorts letters after numbers, so the
    installed version would sort above every fix, and the highest fix, a release candidate perhaps, would
    be taken."""

    key = lambda v: core.vkey(re.sub(r"^v(?=\d)", "", v))
    targets = []
    for s in fixed_values:
        cands = [v.strip() for v in s.split(",") if v.strip()]
        if cands:
            above = [v for v in cands if key(v) > key(installed)]
            targets.append(min(above, key=key) if above else max(cands, key=key))
    return max(targets, key=key) if targets else ""

# Words too common in package and product names to tell whether a KEV name is about them.

_GENERIC_WORDS = {"server", "client", "vulnerability", "the", "and", "for", "with", "via", "cpe"}

def _kev_name_fits(name: str, r: dict) -> bool:

    """Whether a KEV entry's name is about this finding's software: it shares a word with the package
    or product name or, for a product, with the NVD vendors and products it was found through.
    An entry's name can give a different product from the finding's, or only the weakness
    ('Relative Path Traversal')."""

    def words(s: str) -> set[str]:
        return {w for w in re.findall(r"[a-z][a-z0-9]{2,}", s.lower()) if w not in _GENERIC_WORDS}

    mine = words(r["pkg"].replace("_", " ") + " " + (r["path"].replace("_", " ") if r["class"] == "product" else ""))
    return bool(mine & words(name.replace("_", " ")))

def _group_findings(rows: list[dict], info_for, epss: dict, by_epss: bool = False, paid: bool = False) -> list[dict]:

    """Group findings into actions: one per package (or product) and installed version, with the
    version that fixes all of its CVEs. info_for(row) returns extra CVE info, or None to skip. epss
    holds the EPSS scores ({CVE: (score, percentile)}, see exploitation.epss_scores); with by_epss,
    CVEs and groups are ordered by EPSS score, highest first. For exploited CVEs, the extra info is the free
    evidence (see exploitation.free_evidence) or, with paid, VulnCheck's paid evidence (see
    exploitation.paid_evidence), and CVEs and groups are ordered by it."""

    groups: dict[tuple, dict] = {}
    for r in rows:
        k = info_for(r)
        if k is None:
            continue

        # Grouping key. OS packages: scan target, installed version and whether a fix exists. Binary
        # packages built from one source package share its version, so they become one action
        # (unrelated packages that happen to have the same version string are grouped too). Products:
        # name and version. Language packages: type, name, version and whether a fix exists.

        fixable = bool(r["fixed"])
        if r["class"] == "os-pkgs":
            key = ("os", r["target"], r["installed"], fixable)
        elif r["class"] == "product":
            key = ("product", r["pkg"], r["installed"], True)
        else:
            key = ("lang", r["type"], r["pkg"], r["installed"], fixable)

        # Each group collects its fixed versions, package names, statuses and CVEs. Each CVE carries its
        # extra info; its own fixed versions and, for products, where they come from (so a product's
        # report can name the sources and count the CVEs without a fixed version); and a description:
        # an exploited CVE's name on the KEV list, which says what the flaw is (NVD's text can be
        # vague, or call an exploited CVE "unexploited"), unless that name isn't about this software
        # (_kev_name_fits); otherwise the finding's title, or the KEV name if it has none. Paths are
        # kept for everything but OS packages: the path Trivy reports for a package (or the scan target
        # when it gives none), 'software list', or 'via <product ID>' for products. A CVE also carries
        # its EPSS score and percentile, or None when EPSS doesn't score it.

        g = groups.setdefault(key, {
            "kind": key[0], "target": r["target"], "type": r["type"],
            "installed": r["installed"], "fixes": [],
            "packages": set(), "paths": set(), "statuses": set(), "cves": {},
        })
        g["fixes"].append(r["fixed"])
        g["packages"].add(r["pkg"])
        if key[0] != "os":
            g["paths"].add(r["path"] or r["target"])
        g["statuses"].add(r["status"])
        score, pct = epss.get(r["id"], (None, None))
        g["cves"][r["id"]] = {"id": r["id"], "severity": r["severity"], "fixed": r["fixed"],
                              "fixed_by": r.get("fixed_by", ""),
                              "description": k["name"] if _kev_name_fits(k.get("name", ""), r) else
                                             r["title"] or k.get("name", ""),
                              "epss": score, "epss_percentile": pct, **k}

        # A product's CVE also records the NVD products it was found through (its row's path is 'via
        # <product ID>, ...'): an entry like "Confluence" is checked as several products, and some
        # CVEs affect only one of them (e.g. Confluence Data Center, not Confluence Server).

        if r["class"] == "product":
            g["cves"][r["id"]]["via"] = r["path"].removeprefix("via ").split(", ")

    # Per group: CVEs ordered by the strength of the evidence that they're exploited, strongest first
    # (evidence): linked to ransomware (with the paid evidence, also when a family is named) and reported
    # exploited in the RECENT_DAYS days up to today() (a CVE linked to ransomware without such a report is
    # ordered by the rest of its evidence); seen by VulnCheck's canaries, which shows current attacks; a
    # ready-made attack tool (a Metasploit module or Nuclei template), with which anyone can attack it now;
    # the number of exploitation reports, which grows with a CVE's age and fame, so it comes after those;
    # the number of public exploits. The paid evidence holds the free evidence too, so with it the order
    # is the same and only refines it (refined), among the CVEs the free evidence ranks equal: used by
    # botnets; when exploitation was last reported, a ransomware, botnet or threat-actor report or the KEV
    # list's latest report, latest first and never last (day() is that date as a number, 0 for never);
    # the number of threat actors. Either way, then by severity and EPSS score. CVEs that aren't on the KEV
    # list have no such evidence, so only severity and EPSS score order them (EPSS score alone, with
    # by_epss). Each group also gets the fixed version from upgrade_target, and a note for Snap transition
    # packages and for products matched by name. Groups are ordered by the same evidence, each taking its
    # strongest among its CVEs, then by severity and number of CVEs (with by_epss, by their highest EPSS
    # score), except that groups with the Snap note come last, whatever their evidence: they're likely
    # false positives, and the list must lead with the real fixes.

    day = lambda c: int(max(c["last_exploited"], c.get("last_report", "")).replace("-", "") or 0)
    since = (dt.date.fromisoformat(today()) - dt.timedelta(days=RECENT_DAYS)).isoformat()
    active = lambda c: c["ransomware"] and c.get("last_report", "") > since
    evidence = lambda c: (not active(c), not c.get("canaries"), not c.get("attack_tools"),
                          -c.get("exploitation_reports", 0), -c.get("public_exploits", 0))
    refined = lambda c: (not c["botnets"], -day(c), -c["threat_actors"]) if paid else ()
    if by_epss:
        cve_key = lambda c: (-(c["epss"] or 0), c["id"])
    else:
        cve_key = lambda c: (evidence(c) + refined(c)
                             + (-SEVERITY_RANK.get(c["severity"], 0), -(c["epss"] or 0), c["id"]))

    out_groups = []
    for g in groups.values():
        cves = sorted(g["cves"].values(), key=cve_key)
        fixed = upgrade_target(g["installed"], g["fixes"])
        out = {
            "kind": g["kind"], "target": g["target"], "type": g["type"],
            "packages": sorted(g["packages"]), "paths": sorted(g["paths"]),
            "installed": g["installed"], "fixed": fixed, "statuses": sorted(g["statuses"]),
            "ransomware": any(c["ransomware"] for c in cves),
            "max_severity": max((c["severity"] for c in cves), key=lambda s: SEVERITY_RANK.get(s, 0)),
            "cves": cves,
        }

        if g["kind"] == "os" and "snap" in fixed:
            out["note"] = SNAP_NOTE
        if g["kind"] == "product":
            out["note"] = PRODUCT_NOTE
        out_groups.append(out)

    if by_epss:
        out_groups.sort(key=lambda g: (g.get("note") == SNAP_NOTE, -(g["cves"][0]["epss"] or 0)))
    else:
        # A group takes, for each part of the order, the strongest its CVEs give: the smallest of their keys'
        # parts, since every part is smaller for stronger evidence.

        def group_key(g: dict) -> tuple:
            parts = [evidence(c) + refined(c) for c in g["cves"]]
            return ((g.get("note") == SNAP_NOTE,) + tuple(min(p[i] for p in parts) for i in range(len(parts[0])))
                    + (-SEVERITY_RANK.get(g["max_severity"], 0), -len(g["cves"])))

        out_groups.sort(key=group_key)
    return out_groups

def _actionable(g: dict) -> bool:

    """True when there's an update to install: the group has a fixed version, or it's a product matched
    by name, whose update the vendor's advisory gives when NVD doesn't."""

    return bool(g["fixed"]) or g["kind"] == "product"

def build_host_report(host: str, rows: list[dict], kev: dict, *, source: str,
                      os_name: str | None = None, inventory_time: str | None = None,
                      warnings: list[str] | None = None, software_list: list[dict] | None = None,
                      include_critical: bool = False, include_all: bool = False) -> dict:

    """Keep findings whose CVE is on the VulnCheck KEV list, grouped into actions, and those EPSS
    scores as likely to be exploited. With include_critical, also list CRITICAL findings with a fix
    that aren't known or likely to be exploited. With include_all, also list every other CVE found in
    `others`, up to the MAX_OTHER_CVES most severe.

    Exploited groups with an update go to must_fix, the rest to exploited_no_fix. Lists that weren't
    requested (critical_not_exploited, others) are None rather than empty. counts['not_listed']
    counts the CVEs found but in none of the lists, by severity, those in named_exploited among
    them. Looks up the EPSS scores, which may refresh the EPSS file (see exploitation.epss_scores);
    without one, a warning says the likely list is missing.

    The findings of software-list entries checked under a guessed name (their software_list entry's
    guessed, see checks.resolve_items) are in none of those lists and counts: they're in `uncertain`
    (_uncertain), so that a guess is never presented as certain.

    named_exploited lists the findings Trivy names by a GHSA number whose advisory names a CVE on the
    KEV list, without calling them exploited; they stay in the lists and counts they're in.

    With VULNCHECK_PAID on (vulncheck.paid_on), the exploited CVEs carry VulnCheck's paid evidence and
    are ordered by it (exploitation.paid_evidence, with the token from VULNCHECK_API_TOKEN in the
    environment), and vulncheck_data is 'paid'; without it, or when the token can't reach it, they
    carry the free evidence, the KEV list's details and the ready-made attack tools
    (exploitation.free_evidence), and vulncheck_data is 'free'."""

    # A product entry's findings carry its name as written as pkg and its version as installed, which
    # pick out the findings of the entries checked under a guessed name. The EPSS scores and the
    # evidence of exploitation, paid or free, are looked up for those too.

    guessed = {(i["name"], i["version"]): i for i in software_list or [] if i.get("guessed")}
    unsure = [r for r in rows if r["class"] == "product" and (r["pkg"], r["installed"]) in guessed]
    rows = [r for r in rows if not (r["class"] == "product" and (r["pkg"], r["installed"]) in guessed)]

    unique_cves = {r["id"] for r in rows}
    critical_fixable = {r["id"] for r in rows
                        if r["severity"] == "CRITICAL" and (r["fixed"] or r["class"] == "product")}
    epss, epss_date = exploitation.epss_scores(unique_cves | {r["id"] for r in unsure})
    exploited_ids = {r["id"] for r in rows + unsure if r["id"] in kev}
    paid, evidence_warnings = None, []
    if vulncheck.paid_on():
        paid, evidence_warnings = exploitation.paid_evidence(exploited_ids, kev, os.environ.get("VULNCHECK_API_TOKEN", ""))
    evidence = paid
    if paid is None:
        evidence, free_warnings = exploitation.free_evidence(exploited_ids, kev)
        evidence_warnings += free_warnings
    exploited = _group_findings(rows, lambda r: evidence.get(r["id"]), epss, paid=paid is not None)
    must_fix = [g for g in exploited if _actionable(g)]
    no_fix = [g for g in exploited if not _actionable(g)]

    # Likely to be exploited: CVEs not on the KEV list that EPSS scores at exploitation.EPSS_THRESHOLD
    # or more, whatever their severity and whether or not they have a fix, most likely first. Neither
    # these nor the critical findings that follow carry KEV details; ransomware False is all sorting
    # needs.

    likely = _group_findings(rows, lambda r: None if r["id"] in kev or epss.get(r["id"], (0, 0))[0] < exploitation.EPSS_THRESHOLD
                             else {"ransomware": False}, epss, by_epss=True)
    likely_ids = {c["id"] for g in likely for c in g["cves"]}

    critical = None
    if include_critical:
        critical = [g for g in _group_findings(
            rows, lambda r: None if r["id"] in kev or r["id"] in likely_ids or r["severity"] != "CRITICAL"
            else {"ransomware": False}, epss) if _actionable(g)]

    # worst: the CVEs found but in none of the lists above, with the highest severity any of their findings
    # gives. With include_all, the most severe of them become the `others` list; ransomware False is
    # all its sorting needs. Those still left are counted by severity, so that a CVE missing from the
    # lists isn't mistaken for one that wasn't found.

    listed = {c["id"] for g in must_fix + no_fix + likely + (critical or []) for c in g["cves"]}
    worst: dict[str, int] = {}
    for r in rows:
        if r["id"] not in listed:
            worst[r["id"]] = max(worst.get(r["id"], 0), SEVERITY_RANK.get(r["severity"], 0))

    others = None
    if include_all:
        keep = set(sorted(worst, key=lambda i: (-worst[i], i))[:MAX_OTHER_CVES])
        others = _group_findings(rows, lambda r: {"ransomware": False} if r["id"] in keep else None, epss)
        worst = {i: w for i, w in worst.items() if i not in keep}
    not_listed = {s: n for s, rank in SEVERITY_RANK.items() if (n := sum(w == rank for w in worst.values()))}

    uncertain = _uncertain(list(guessed.values()), unsure, kev, evidence, epss, paid is not None, include_critical)

    # The findings Trivy names by a GHSA number, GitHub's advisory number, because GitHub's advisory has no CVE
    # alias, whose title or description names a CVE on the KEV list (their named_cves). They're never called
    # exploited: an advisory's text names a CVE whether the package has that flaw or only a similar one, which the
    # text can't tell apart. So each is reported as naming the CVE (names), for the reader to check, and stays in
    # the lists and counts it was in. A CVE doesn't count when a finding of the same package and installed version
    # has it as its own ID: that finding is listed as exploited already. Rows built without the field (products
    # matched by name) name none.

    own = {(r["pkg"], r["installed"], r["id"]) for r in rows}
    names = lambda r: [c for c in r.get("named_cves", "").split(",") if c in kev
                       and (r["pkg"], r["installed"], c) not in own] if r["id"].startswith("GHSA-") else []
    named_exploited = _group_findings(rows, lambda r: {"ransomware": False, "names": n} if (n := names(r)) else None,
                                      epss)

    warnings = list(warnings or []) + evidence_warnings
    if epss_date is None:
        warnings.append("EPSS scores aren't available (the download failed), so CVEs likely to be exploited "
                        "couldn't be picked out.")

    return {
        "host": host, "source": source, "os": os_name, "inventory_time": inventory_time,
        "scanned_at": core.now_iso(), "epss_date": epss_date, "vulncheck_data": "free" if paid is None else "paid",
        "counts": {
            "findings": len(rows), "unique_cves": len(unique_cves),
            "critical_fixable_cves": len(critical_fixable),
            "must_fix_actions": len(must_fix),
            "must_fix_cves": len({c["id"] for g in must_fix for c in g["cves"]}),
            "exploited_no_fix_cves": len({c["id"] for g in no_fix for c in g["cves"]}),
            "likely_exploited_cves": len(likely_ids),
            "not_listed": not_listed,
        },
        "must_fix": must_fix, "exploited_no_fix": no_fix, "named_exploited": named_exploited, "likely_exploited": likely,
        "critical_not_exploited": critical, "others": others, "uncertain": uncertain,
        "software_list": software_list, "warnings": warnings,
    }

def _uncertain(entries: list[dict], rows: list[dict], kev: dict, info: dict, epss: dict, paid: bool,
               include_critical: bool) -> list[dict]:

    """The uncertain list: one group per software-list entry checked under a guessed name (`entries`,
    their coverage entries), from its findings (`rows`), built as build_host_report's lists build
    theirs: its exploited CVEs, with info's details (the free evidence, or the paid evidence when paid),
    ordered as the must-fix table's; then those likely to be exploited, by EPSS score; then, with
    include_critical, the critical ones, which have a fix as every product does. A CVE carries KEV
    details (date_added) only if it's exploited. The group's fixed version fixes all of them.

    Each group also has the guessed name (guessed), the NVD products any of its findings came through
    (products), how many of its CVEs are in none of those three (other_cves), and its coverage result
    (result). An entry without such CVEs still gets a group, with none."""

    likely = lambda r: r["id"] not in kev and epss.get(r["id"], (0, 0))[0] >= exploitation.EPSS_THRESHOLD
    out = []
    for e in entries:
        mine = [r for r in rows if (r["pkg"], r["installed"]) == (e["name"], e["version"])]
        groups = (_group_findings(mine, lambda r: info.get(r["id"]), epss, paid=paid)
                  + _group_findings(mine, lambda r: {"ransomware": False} if likely(r) else None, epss, by_epss=True)
                  + _group_findings(mine, lambda r: {"ransomware": False} if include_critical and r["id"] not in kev
                                    and not likely(r) and r["severity"] == "CRITICAL" else None, epss))
        cves = [c for g in groups for c in g["cves"]]
        out.append({
            "kind": "product", "target": "software list", "type": "cpe", "packages": [e["name"]],
            "paths": sorted({p for g in groups for p in g["paths"]}), "installed": e["version"],
            "fixed": upgrade_target(e["version"], [c["fixed"] for c in cves]),
            "statuses": sorted({s for g in groups for s in g["statuses"]}),
            "ransomware": any(c["ransomware"] for c in cves),
            "max_severity": max((c["severity"] for c in cves), key=lambda s: SEVERITY_RANK.get(s, 0), default="UNKNOWN"),
            **({"note": PRODUCT_NOTE} if cves else {}), "cves": cves,
            "guessed": e["guessed"], "products": sorted({p for r in mine for p in r["path"].removeprefix("via ").split(", ")}),
            "other_cves": len({r["id"] for r in mine} - {c["id"] for c in cves}), "result": e["result"],
        })
    return out

def finding_keys(host_report: dict) -> set[str]:

    """The exploited findings of a host report as 'package/package|CVE-ID' strings, for comparing one
    run with the previous one."""

    return {f"{'/'.join(g['packages'])}|{c['id']}"
            for g in host_report["must_fix"] + host_report["exploited_no_fix"] for c in g["cves"]}

def cell(s) -> str:

    """Text for a Markdown table cell: '|' escaped and newlines turned into spaces."""

    return str(s).replace("|", "\\|").replace("\n", " ")

def _cve_list(cves: list[dict], limit: int = 6, epss: bool = False) -> str:

    """The first `limit` CVE IDs, each exploited one tagged with the evidence the tables are ordered by
    (with epss, each with its EPSS score instead), plus '+N more' for the rest, which
    render_host_markdown lists in full at the end of the host's section. The tag is the same with the free
    and the paid evidence: ransomware, seen by VulnCheck's canaries, the ready-made attack tools
    ('Metasploit', 'Nuclei') and the number of exploitation reports; the paid details are in the
    Exploitation column (_exploitation)."""

    def tag(c: dict) -> str:
        if epss:
            return f" (EPSS {epss_percent(c)})"
        n = c.get("exploitation_reports", 0)
        t = (["ransomware"] if c["ransomware"] else []) + (["seen by canaries"] if c.get("canaries") else []) \
            + c.get("attack_tools", []) + ([f"{n} report{'s' if n > 1 else ''}"] if n else [])
        return f" ({', '.join(t)})" if t else ""

    parts = [c["id"] + tag(c) for c in cves[:limit]]
    if len(cves) > limit:
        parts.append(f"+{len(cves) - limit} more, listed below")
    return ", ".join(parts)

def _names(names: list[str]) -> str:

    """At most two names, then '+N' for the rest: 'Akira, Rhysida +2'."""

    return ", ".join(names[:2]) + (f" +{len(names) - 2}" if len(names) > 2 else "")

def epss_percent(c: dict) -> str:

    """A CVE's EPSS score as a percentage: '53%', or '0.043%' below one per cent."""

    s = c["epss"] * 100
    return f"{s:.0f}%" if s >= 1 else f"{s:.2g}%"

def _epss_text(c: dict) -> str:

    """A CVE's EPSS score with its percentile, e.g. 'EPSS 53% (percentile 99)'."""

    return f"EPSS {epss_percent(c)} (percentile {c['epss_percentile'] * 100:.0f})"

def _exploitation(c: dict) -> str:

    """The Exploitation column for a CVE. One on the KEV list (it carries KEV details): its evidence of
    exploitation, strongest first as in the tables' order, then whether CISA lists it too and since
    when it's on VulnCheck's KEV list (named in full, so the date isn't read as CISA's). First what the
    tag gives: linked to ransomware, seen by VulnCheck's canaries ('VulnCheck canaries'), the ready-made
    attack tools ('Metasploit and Nuclei'), the number of exploitation reports ('N reports', as the tag
    words it). Then, with the free evidence, the public exploits VulnCheck knows and their kinds; with
    VulnCheck's paid evidence, the ransomware families and when ransomware was last reported exploiting it
    (with ransomware), the number of exploits known with their maturity and whether one is commercial, and
    the botnets and the number of threat actors, each with when they were last reported exploiting it.
    Any other CVE: its EPSS score."""

    if "date_added" not in c:
        return _epss_text(c) if c["epss"] is not None else "no EPSS score"
    paid, n = "last_exploited" in c, c["exploitation_reports"]
    parts = []
    if c["ransomware"]:
        parts.append("ransomware" + (f": {_names(c['ransomware_families'])}" if paid and c["ransomware_families"] else "")
                     + (f" (last {c['last_ransomware']})" if paid and c["last_ransomware"] else ""))
    if c["canaries"]:
        parts.append("VulnCheck canaries")
    if c.get("attack_tools"):
        parts.append(" and ".join(c["attack_tools"]))
    if n:
        parts.append(f"{n} report{'s' if n > 1 else ''}")
    if paid:
        a, x = c["threat_actors"], c["exploits"]
        if x:
            kind = [k for k in ({"weaponized": "weaponised", "poc": "proof of concept"}.get(c["exploit_maturity"]),
                                "commercial" if c["commercial_exploit"] else None) if k]
            parts.append(f"{x} exploit{'s' if x > 1 else ''}" + (f" ({', '.join(kind)})" if kind else ""))
        if c["botnets"]:
            parts.append(f"botnets: {_names(c['botnets'])}" + (f" (last {c['last_botnet']})" if c["last_botnet"] else ""))
        if a:
            parts.append(f"{a} threat actor{'s' if a > 1 else ''}"
                         + (f" (last {c['last_threat_actor']})" if c["last_threat_actor"] else ""))
    elif c["public_exploits"]:
        x = c["public_exploits"]
        parts.append(f"{x} public exploit{'s' if x > 1 else ''}"
                     + (f" ({', '.join(c['exploit_types'])})" if c["exploit_types"] else ""))
    if c["cisa_kev"]:
        parts.append("CISA KEV")
    parts.append("in VulnCheck KEV" + (f" since {c['date_added']}" if c["date_added"] else ""))
    return "; ".join(parts)

def _group_name(g: dict) -> str:

    """The Software column for a group: up to four OS package names, a product's name, or a language
    package as 'name (type)'."""

    if g["kind"] == "os":
        p = g["packages"]
        return ", ".join(p[:4]) + (f" (+{len(p) - 4} more)" if len(p) > 4 else "")
    if g["kind"] == "product":
        return g["packages"][0]
    return f"{g['packages'][0]} ({g['type']})"

def group_short_name(g: dict) -> str:

    """A shorter Software column, for the table of every CVE: for a group of several OS packages,
    its shortest package name (usually the base package the others are built around: nodejs, not
    libnode-dev) and how many more there are; otherwise the same as _group_name. The tables above it
    give the full list."""

    p = g["packages"]
    if g["kind"] != "os" or len(p) == 1:
        return _group_name(g)
    return f"{min(p, key=lambda n: (len(n), n))} +{len(p) - 1}"

def _group_where(g: dict) -> str:

    """The Where column for a group: 'OS package', or up to three of its paths."""

    if g["kind"] == "os":
        return "OS package"
    p = g["paths"]
    return "; ".join(p[:3]) + (f"; +{len(p) - 3} more" if len(p) > 3 else "")

def _fixed_text(g: dict) -> str:

    """The Fixed in column for a group: its fixed version, or else 'see vendor advisory' for a product
    and 'no fix yet' for a package. A product's version comes from the CVE records, so it's marked with
    its sources (NVD, VulnCheck, Anchore, vendor) and the number of its CVEs whose records give no fixed
    version: the update may have to be later than shown."""

    if not g["fixed"]:
        return "see vendor advisory" if g["kind"] == "product" else "no fix yet"
    if g["kind"] != "product":
        return g["fixed"]
    n = sum(not c["fixed"] for c in g["cves"])
    by = ", ".join(sorted({c["fixed_by"] for c in g["cves"] if c["fixed"]}))
    return f"{g['fixed']} ({by})" + (f"; {n} CVE{'s' if n > 1 else ''} without a fixed version: see vendor advisory"
                                     if n else "")

def _notes(groups: list[dict], shown: set[tuple[str, str]]) -> list[str]:

    """Markdown lines for the notes of these groups: one '> Note on <software>: <note>' line per
    distinct note, each followed by a blank line, leaving out (note, software) pairs already in
    `shown`, which it adds to."""

    notes: dict[str, list[str]] = {}
    for g in groups:
        if g.get("note") and (g["note"], _group_name(g)) not in shown:
            shown.add((g["note"], _group_name(g)))
            notes.setdefault(g["note"], []).append(_group_name(g))
    return [line for note, names in notes.items() for line in (f"> Note on {', '.join(names)}: {note}", "")]

def render_host_markdown(r: dict, heading: str = "##") -> str:

    """One host's section of a report in Markdown: details (for a running container's image, also how to
    update it and whether its Java software was checked), warnings and counts, then tables for must
    fix, exploited with no fix, the uncertain identifications (only when there are any), likely to be
    exploited (when EPSS scores were available), critical findings and every other CVE (each only when
    requested; an empty list prints 'None.'), every CVE in those tables with a description, and the
    software list coverage. `heading` is the section's heading level."""

    c = r["counts"]
    lines = [f"{heading} {r['host']}", ""]
    meta = [f"source: {r['source']}"]
    if r.get("os"):
        meta.append(f"OS: {r['os']}")
    if r.get("inventory_time"):
        meta.append(f"package list received: {r['inventory_time']}")
    lines += ["_" + " · ".join(meta) + "_", ""]

    # The report of a running container's image (must_fix.scan_images): its fixes come with a newer
    # image: for one pinned by digest (repository@sha256:...), which pulling gives again unchanged, a newer
    # one pinned where the digest is set; otherwise pulled when it came from a registry, or rebuilt. With
    # SCAN_CONTAINER_JAVA off, Trivy skipped its Java archives without saying whether it had any, so every
    # such section says so.

    if r.get("container_image"):
        action = ("pin a newer image where its digest is set" if "@" in r["container_image"]
                  else "pull a newer image" if r["registry_digest"] else "rebuild the image")
        action += " and recreate its containers"
        java = "" if r["java_checked"] else " Java software in this image wasn't checked (`SCAN_CONTAINER_JAVA` is off)."
        lines += [f"To update it: {action}.{java}", ""]

    for w in r.get("warnings", []):
        lines.append(f"> ⚠ {w}")
    if r.get("warnings"):
        lines.append("")

    plural = lambda n: "" if n == 1 else "s"
    lines.append(f"**{c['must_fix_actions']} must-fix update{plural(c['must_fix_actions'])}** covering "
                 f"{c['must_fix_cves']} exploited CVE{plural(c['must_fix_cves'])}; {c['exploited_no_fix_cves']} "
                 f"exploited CVE{plural(c['exploited_no_fix_cves'])} with no fix yet. (All findings: {c['unique_cves']} "
                 f"CVE{plural(c['unique_cves'])}, {c['critical_fixable_cves']} critical with a fix.)")
    if c["not_listed"]:
        why = (f"because they aren't {'known or likely' if r['epss_date'] else 'known'} to be exploited"
               if r["others"] is None else f"beyond the {MAX_OTHER_CVES} most severe other CVEs")
        lines.append(f"Also found but not listed below, {why}: "
                     + ", ".join(f"{n} {s.lower()}" for s, n in c["not_listed"].items()) + ".")

    # The advisories that name an exploited CVE (named_exploited), in the same paragraph as the counts, where they
    # are counted: each with its software, installed and fixed versions and the exploited CVEs it names, for the
    # reader to check whether it's the same flaw. A report written before the list existed has none.

    named = sorted(((g, e) for g in r.get("named_exploited") or [] for e in g["cves"]),
                   key=lambda x: (_group_name(x[0]), x[1]["id"]))
    if named:
        lines.append("To check: these advisories name an exploited CVE, which may or may not be the same flaw: "
                     + "; ".join(f"{e['id']} ({_group_name(g)} {g['installed']}, "
                                 + (f"fixed in {g['fixed']}" if g["fixed"] else "no fix yet")
                                 + f") names {', '.join(e['names'])}" for g, e in named) + ".")
    lines.append("")

    # Must fix, followed by its groups' notes. shown_notes remembers which (note, software) pairs are
    # out, so the uncertain identifications and the likely-to-be-exploited table only add new ones.

    shown_notes: set[tuple[str, str]] = set()
    if r["must_fix"]:
        lines += [f"{heading}# Must fix: update available", "",
                  "| Software | Installed | Fixed in | Exploited CVEs | Where |",
                  "|---|---|---|---|---|"]
        for g in r["must_fix"]:
            lines.append(f"| {cell(_group_name(g))} | {cell(g['installed'])} | "
                         f"{cell(_fixed_text(g))} | "
                         f"{cell(_cve_list(g['cves']))} | {cell(_group_where(g))} |")
        lines.append("")

        lines += _notes(r["must_fix"], shown_notes)

    if r["exploited_no_fix"]:
        lines += [f"{heading}# Exploited, no fix available yet", "",
                  "| Software | Installed | Status | Exploited CVEs | Where |",
                  "|---|---|---|---|---|"]
        for g in r["exploited_no_fix"]:
            lines.append(f"| {cell(_group_name(g))} | {cell(g['installed'])} | {cell(', '.join(g['statuses']))} | "
                         f"{cell(_cve_list(g['cves']))} | {cell(_group_where(g))} |")
        lines.append("")

    if not r["must_fix"] and not r["exploited_no_fix"]:
        lines += [f"Nothing on the known-exploited list affects this {'image' if r.get('container_image') else 'host'}.", ""]

    # The uncertain identifications, apart from every other table: one row per entry checked under a
    # guessed name, with what it was taken as and only the NVD products that gave it CVEs, its exploited
    # CVEs tagged as in the must-fix table, those likely to be exploited and the critical ones (see
    # _uncertain), the version that fixes them, and how many others were found, or why it wasn't checked.

    if r.get("uncertain"):
        lines += [f"{heading}# Uncertain identifications: check again with the right name if a guess is wrong", "",
                  "These names weren't known as written, so each was taken as the nearest name NVD knows and "
                  "checked. Their CVEs aren't in the other tables or counts.", "",
                  "| Software | Installed | Taken as | Exploited CVEs | Likely or critical CVEs | Fixed in | Other CVEs |",
                  "|---|---|---|---|---|---|---|"]
        for g in r["uncertain"]:
            exploited = [c for c in g["cves"] if "date_added" in c]
            likely = [c for c in g["cves"] if "date_added" not in c and (c["epss"] or 0) >= exploitation.EPSS_THRESHOLD]
            critical = [c for c in g["cves"] if c not in exploited and c not in likely]
            taken = g["guessed"] + (f" ({', '.join(p.split(':', 3)[3] for p in g['products'])})" if g["products"] else "")
            other = "; ".join(([_cve_list(likely, epss=True)] if likely else [])
                              + ([f"critical: {_cve_list(critical)}"] if critical else []))
            lines.append(f"| {cell(_group_name(g))} | {cell(g['installed'])} | {cell(taken)} | "
                         f"{cell(_cve_list(exploited) or 'none')} | {cell(other or 'none')} | "
                         f"{cell(_fixed_text(g) if g['cves'] else '-')} | "
                         f"{cell(g['other_cves'] if g['result'].startswith('checked') else g['result'])} |")
        lines.append("")
        lines += _notes(r["uncertain"], shown_notes)

    # Likely to be exploited, by EPSS score: shown whenever EPSS scores were available (otherwise a
    # warning says so), and always described as the estimate it is.

    if r["epss_date"]:
        lines += [f"{heading}# Likely to be exploited (not on the KEV list)", ""]
        if r["likely_exploited"]:
            lines += [f"EPSS, FIRST's daily model, gives each of these a probability of {exploitation.EPSS_THRESHOLD:.0%} or "
                      f"more of being exploited in the next 30 days (scores of {r['epss_date']}). That's an "
                      "estimate, not evidence of exploitation.", "",
                      "| Software | Installed | Fixed in | CVEs | Where |", "|---|---|---|---|---|"]
            for g in r["likely_exploited"]:
                lines.append(f"| {cell(_group_name(g))} | {cell(g['installed'])} | {cell(_fixed_text(g))} | "
                             f"{cell(_cve_list(g['cves'], epss=True))} | {cell(_group_where(g))} |")
            lines.append("")
            lines += _notes(r["likely_exploited"], shown_notes)
            lines.pop()
        else:
            lines.append(f"None: EPSS (FIRST, scores of {r['epss_date']}) gives no other CVE found here a "
                         f"probability of {exploitation.EPSS_THRESHOLD:.0%} or more of being exploited in the next 30 days.")
        lines.append("")

    if r.get("critical_not_exploited") is not None:
        crit = r["critical_not_exploited"]
        lines += [f"{heading}# Critical, update available (not known to be exploited)", ""]
        if crit:
            lines += ["| Software | Installed | Fixed in | Critical CVEs | Where |", "|---|---|---|---|---|"]
            for g in crit:
                lines.append(f"| {cell(_group_name(g))} | {cell(g['installed'])} | "
                             f"{cell(_fixed_text(g))} | "
                             f"{cell(_cve_list(g['cves']))} | {cell(_group_where(g))} |")
        else:
            lines.append("None.")
        lines.append("")

    if r["others"] is not None:
        lines += [f"{heading}# Other CVEs found (not known to be exploited)", ""]
        if r["others"]:
            lines += ["| Software | Installed | Fixed in | CVEs | Where |", "|---|---|---|---|---|"]
            for g in r["others"]:
                lines.append(f"| {cell(_group_name(g))} | {cell(g['installed'])} | "
                             f"{cell(_fixed_text(g))} | "
                             f"{cell(_cve_list(g['cves']))} | {cell(_group_where(g))} |")
        else:
            lines.append("None.")
        lines.append("")

    # Table rows show at most six CVE IDs. Every CVE of every row is listed here with its severity, how
    # it's known to be exploited (KEV details) or how likely that is (EPSS), the software it affects
    # (in short, see group_short_name, as the tables above name it in full),
    # its own fixed versions and a short description, so an administrator can see what each one is,
    # and which CVE needs which update, without looking it up. A product's fixed
    # version is marked with its source (NVD, VulnCheck, Anchore or vendor); a CVE without one shows why: a product's fix
    # is in the vendor's advisory, a package has none yet.
    # Only the CVEs of the `others` list (include_all) have their descriptions cut to 200 characters
    # here, and the JSON keeps them whole: that list can be hundreds of CVEs long, some first sentences
    # of NVD's descriptions run to thousands of characters, and the report must stay within what an
    # MCP client accepts.

    groups = [(g, False) for g in r["must_fix"] + r["exploited_no_fix"] + r["likely_exploited"]
              + (r.get("critical_not_exploited") or []) + (r.get("uncertain") or [])]
    groups += [(g, True) for g in r["others"] or []]
    if groups:
        lines += [f"{heading}# All CVEs in the tables above", "",
                  "| CVE | Severity | Exploitation | Software | Fixed in | Description |", "|---|---|---|---|---|---|"]
        for g, other in groups:

            # When a product entry was checked as several NVD products, a CVE found through only some
            # of them names those, e.g. 'Confluence (atlassian:confluence_data_center only)', so that
            # nobody has to guess whether it applies to the edition they run.

            products = {p for c in g["cves"] for p in c.get("via", [])}
            for c in g["cves"]:
                software = group_short_name(g)
                if len(products) > 1 and set(c["via"]) != products:
                    software += f" ({', '.join(p.split(':', 3)[3] for p in c['via'])} only)"
                fixed = (c["fixed"] + (f" ({c['fixed_by']})" if c["fixed_by"] else "") if c["fixed"]
                         else "see vendor advisory" if g["kind"] == "product" else "no fix yet")
                desc = c["description"]
                if other and len(desc) > 200:
                    desc = desc[:197].rstrip() + "..."
                lines.append(f"| {c['id']} | {c['severity'].lower()} | {cell(_exploitation(c))} | "
                             f"{cell(software)} | {cell(fixed)} | {cell(desc)} |")
        lines.append("")

    # The coverage of the software list, without the entries checked under a guessed name: the
    # uncertain identifications say what those were taken as.

    coverage = [i for i in r.get("software_list") or [] if not i.get("guessed")]
    if coverage:
        lines += [f"{heading}# Software list coverage", "",
                  "| Software | Version | Match | Result |", "|---|---|---|---|"]
        for i in coverage:
            lines.append(f"| {cell(i['name'])} | {cell(i['version'])} | {cell(i['match'])} | {cell(i['result'])} |")
        lines.append("")
    return "\n".join(lines)

def data_used(host_reports: list[dict]) -> str:

    """Which VulnCheck data these host reports used, for the report's line about the KEV list: 'with
    VulnCheck exploit intelligence' when any of them used the paid evidence, else 'free data'. A
    reader needs it to read the evidence: no threat actors means something only with the paid data.
    A host whose report couldn't use the paid evidence has a warning saying so."""

    return ("with VulnCheck exploit intelligence" if any(h["vulncheck_data"] == "paid" for h in host_reports)
            else "free data")

def evidence_note(host_reports: list[dict]) -> str:

    """What the short words of these host reports' exploitation evidence mean: the EVIDENCE_NOTES line of each kind
    of VulnCheck data used by a host report that lists an exploited CVE (in its must-fix, exploited-no-fix or
    uncertain lists), the free one first, as paragraphs; '' when none lists one. The tags and the Exploitation
    column use short words ("seen by canaries", "Nuclei", "weaponised") that say nothing to a reader who doesn't
    know VulnCheck's canaries, or that a Nuclei template is attack code anyone can download."""

    used = {h["vulncheck_data"] for h in host_reports
            if h["must_fix"] or h["exploited_no_fix"]
            or any("date_added" in c for g in h.get("uncertain") or [] for c in g["cves"])}
    return "\n\n".join(EVIDENCE_NOTES[d] for d in ("free", "paid") if d in used)

def render_report_markdown(report: dict) -> str:

    """The full Markdown report of a must_fix.py run: title, what "must fix" means, what the exploitation
    evidence's short words mean when a host lists an exploited CVE (evidence_note), KEV details, a summary
    table, errors, then each host's section with its changes since the previous run.

    The <!-- ACTION-PLAN --> line is a placeholder: after the run, scheduler.py has Claude Code
    replace it with a written action plan, and checks that it's gone to tell whether that worked."""

    kev = report["kev"]
    note = evidence_note(report["hosts"])
    lines = [
        f"# Must-fix vulnerabilities: {report['generated_at'][:16].replace('T', ' ')} UTC", "",
        "\"Must fix\" means installed software is affected by a CVE that VulnCheck reports as exploited "
        f"in the wild (VulnCheck KEV, {data_used(report['hosts'])}), and an update exists.", "",
        *([note, ""] if note else []),
        f"_VulnCheck KEV: {kev.get('cves', '?')} CVEs, "
        f"downloaded {kev.get('file_time', '?')[:16].replace('T', ' ')} UTC_",
        "", "<!-- ACTION-PLAN -->", "",
        "## Summary", "",
        "| Host | Source | Must-fix updates | Exploited CVEs (fixable) | Exploited, no fix | New since last run |",
        "|---|---|---|---|---|---|",
    ]

    for h in report["hosts"]:
        c = h["counts"]
        ch = report.get("changes", {}).get(h["host"], {})
        lines.append(f"| {cell(h['host'])} | {cell(h['source'])} | {c['must_fix_actions']} | {c['must_fix_cves']} | "
                     f"{c['exploited_no_fix_cves']} | {ch.get('new', '-')} |")
    for e in report.get("errors", []):
        lines.append(f"\n> ❌ {e}")
    lines.append("")

    for h in report["hosts"]:
        lines.append(render_host_markdown(h))
        ch = report.get("changes", {}).get(h["host"])
        if ch and (ch["new_ids"] or ch["resolved"]):
            lines.append(f"Changes since last run: {ch['new']} new ({', '.join(ch['new_ids'][:10]) or 'none'}"
                         f"{', …' if len(ch['new_ids']) > 10 else ''}), {ch['resolved']} resolved.")
            lines.append("")
    return "\n".join(lines)
