"""Matching by name: the CVEs that affect a product version, taken from NVD's records of the product's
CVEs (through VulnCheck's mirror) and evaluated here against the version, with the fixed versions the
records give. Also the store of the records of the KEV CVEs NVD hasn't analysed, whose analysis by
VulnCheck or Anchore product_cves uses where NVD has none.

Terms used in this module:
- CPE name: NVD's identifier for a product version, cpe:2.3:<part>:<vendor>:<product>:<version>:...
  (13 colon-separated fields); a product ID is its first five fields, cpe:2.3:<part>:<vendor>:<product>
- NVD's dictionary: the CPE names NVD knows (its CPE dictionary)

Python 3.10+ standard library only.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import core
import products
import vulncheck

def cpe_count(match_string: str, token: str) -> int:

    """How many NVD dictionary entries start with this CPE prefix (e.g. cpe:2.3:a:f5:nginx:1.18.0)."""

    return int(vulncheck.nvd_get("cpes/2.0", {"cpeMatchString": match_string, "resultsPerPage": 1}, token)
               .get("totalResults") or 0)

def cpe_names(ref: str, token: str) -> list[str]:

    """NVD dictionary entries (full CPE names) for a product ID's version, e.g. for
    cpe:2.3:a:f5:nginx:1.18.0:... -> ['cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*'].

    Deprecated entries are included, because older CVEs still point at them, and so are the entries
    that replace them (deprecatedBy). At most 50 entries are fetched; duplicates are removed."""

    d = vulncheck.nvd_get("cpes/2.0", {"cpeMatchString": ":".join(ref.split(":")[:6]), "resultsPerPage": 50}, token)
    names = []
    for p in d.get("products") or []:
        cpe = p.get("cpe") or {}
        if cpe.get("cpeName"):
            names.append(cpe["cpeName"])
        names += [x["cpeName"] for x in cpe.get("deprecatedBy") or [] if x.get("cpeName")]
    return list(dict.fromkeys(names))

# _CPE_SPLIT splits a CPE name on colons that aren't escaped with a backslash. PRODUCT_SCAN_LIMIT is
# the most CVEs to fetch when checking a version by range; a product with more is reported as having
# too many to scan.

_CPE_SPLIT = re.compile(r"(?<!\\):")
PRODUCT_SCAN_LIMIT = 10000

def cpe_fields(cpe: str) -> list[str]:

    """The fields of a CPE name, split on unescaped colons and padded with '*' to 13."""

    f = _CPE_SPLIT.split(cpe)
    return f + ["*"] * (13 - len(f))

def _unescape(v: str) -> str:

    """Remove the backslash escapes from a CPE field."""

    return re.sub(r"\\(.)", r"\1", v)

# Edition values that mean the ordinary product rather than a separately versioned edition.

DEFAULT_EDITIONS = {"open_source", "opensource", "community", "oss", "free", "core", "standard"}

def _editions(f: list[str]) -> set[str]:

    """Specific edition values of a CPE (edition and sw_edition fields), e.g. {'enterprise'}."""

    return {_unescape(f[i]).lower() for i in (7, 9) if f[i] not in ("*", "-", "")}

def _same_scheme(m: dict, f: list[str], version: str | None) -> bool:

    """Whether a version is in the version scheme of a cpeMatch item: its leading number lies between
    the leading numbers of the item's single version, or of its range bounds. '16.0.18526.20425' is
    in the scheme of a range ending at '16.0.18526.20508'; '0.58' isn't in that of one ending at
    '1.43.7.2'. False when the version, or the item, has no leading number."""

    cv = _unescape(f[5])
    given = [cv] if cv not in ("*", "-", "") else \
        [m[k] for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding",
                        "versionEndExcluding") if m.get(k)]
    leads = [int(x.group()) for x in (re.match(r"\d+", s) for s in given) if x]
    lead = re.match(r"\d+", version or "")
    return bool(leads and lead) and min(leads) <= int(lead.group()) <= max(leads)

def cve_affects(cve: dict, part: str, vendor: str, product: str, version: str | None,
                name: str = "") -> bool:

    """True if one of the CVE's configurations marks this product as *vulnerable* (not merely the
    platform, e.g. Linux under a Flash Player bug) and, when `version` is given, covers that version
    exactly or through its affected range. See affecting_items."""

    return next(affecting_items(cve, part, vendor, product, version, name), None) is not None

def affecting_items(cve: dict, part: str, vendor: str, product: str, version: str | None,
                    name: str = ""):

    """Yield each of the CVE's cpeMatch items that marks this product as *vulnerable* (not merely the
    platform, e.g. Linux under a Flash Player bug) and, when `version` is given, covers that version
    exactly or through its affected range. A covering range's versionEndExcluding is the first
    version of that release line with the fix.

    Editions: when a CVE lists the product both for a default edition ('-', open source, community)
    and for a named one (enterprise, plus), the named edition's items only apply if `name` mentions
    it or `version` is in the item's version scheme (_same_scheme). Metabase's Enterprise range
    "below 1.43.7.2" must not catch open-source 0.58, but SharePoint's Subscription Edition range
    "below 16.0.18526.20508" must catch build 16.0.18526.20425 whatever the name."""

    v = (version or "").lower()

    # Collect the CVE's cpeMatch items for this vendor and product that are marked vulnerable; the
    # part (a, o or h) must match too, unless the item has '*'. Items with vulnerable false are
    # platforms the bug runs on, not affected products.

    matches = []
    for cfg in cve.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                f = cpe_fields(m.get("criteria", ""))
                if f[3] == vendor and f[4] == product and f[2] in (part, "*"):
                    matches.append((m, f))

    # has_default: the CVE also lists the product under a default edition (none, or one of
    # DEFAULT_EDITIONS). words: the words of `name`, to recognise a named edition.

    has_default = any(not (_editions(f) - DEFAULT_EDITIONS) for _, f in matches)
    words = set(re.findall(r"[a-z0-9]+", name.lower()))

    for m, f in matches:

        # Skip an item for another edition than the one the software (`name`) presumably is, unless
        # the version is in that item's version scheme: then the item can't be told apart from the
        # software's edition by version, so it counts. Without a version (the dictionary lookup
        # already matched it), any remaining vulnerable item counts.

        named = _editions(f) - DEFAULT_EDITIONS
        if named and has_default and not (named & words) and not _same_scheme(m, f, version):
            continue
        if version is None:
            yield m
            continue

        # An item for a single version, possibly with an update field (9.3 + p1). The version matches
        # when it equals the item's version, with or without the update, or compares equal to
        # version + update. An item whose update is '*' also covers the version followed by an update
        # suffix: '9.3p1' matches an item for 9.3 with any update, but '9.3.1' and '9.31' don't.

        cv, cu = _unescape(f[5]).lower(), _unescape(f[6]).lower()
        if cv not in ("*", "-", ""):
            full = cv + (cu if cu not in ("*", "-", "") else "")
            if v in (cv, full) or core.vcmp(full, v) == 0 or \
               (cu == "*" and v.startswith(cv) and len(v) > len(cv) and not (v[len(cv)].isdigit() or v[len(cv)] == ".")):
                yield m
            continue

        # An item without a single version and without range bounds covers every version ('*', or
        # '-' = version not applicable, e.g. appliances). Otherwise the version must lie within the
        # bounds that are given, compared with core.vcmp.

        si, se = m.get("versionStartIncluding"), m.get("versionStartExcluding")
        ei, ee = m.get("versionEndIncluding"), m.get("versionEndExcluding")
        if not (si or se or ei or ee):
            yield m
        elif not ((si and core.vcmp(v, si) < 0) or (se and core.vcmp(v, se) <= 0) or
                  (ei and core.vcmp(v, ei) > 0) or (ee and core.vcmp(v, ee) >= 0)):
            yield m

def _cve_objects(params: dict, token: str, limit: int = 10000) -> list[dict]:

    """All CVE records for an NVD CVE query, fetched 2,000 per page, stopping after `limit` records."""

    out, start = [], 0
    while True:
        d = vulncheck.nvd_get("cves/2.0", dict(params, resultsPerPage=2000, startIndex=start), token)
        vulns = d.get("vulnerabilities") or []
        out += [v.get("cve") or {} for v in vulns]
        start += len(vulns)
        if not vulns or start >= int(d.get("totalResults") or 0) or start >= limit:
            return out

def product_cves(ref: str, token: str, allow_ranges: bool = True, name: str = "") -> tuple[list[dict], str]:

    """CVEs that affect this product version, as [{'id', 'severity', 'description', 'fixed',
    'fixed_by'}] (description: the first sentence of NVD's description; fixed and fixed_by: see
    _nvd_fixed), plus how it was checked:
    'dictionary' (the version is in NVD's dictionary), 'version ranges' (it isn't, so every CVE of
    the product was checked against its affected ranges), 'no CVEs for product', 'unknown product',
    'too many to scan', or 'skipped' (a candidate that only counts when NVD's dictionary has this exact
    version, and it doesn't). name is the software name as written; cve_affects uses it to tell which
    edition is meant.

    A product that was checked ('dictionary', 'version ranges', 'no CVEs for product') also gets the
    exploited CVEs NVD hasn't analysed whose analysis covers the version: with VULNCHECK_PAID on
    VulnCheck's where there is one and Anchore's otherwise, without it Anchore's (see KEV_STORE).
    Those carry 'analysis' ('VulnCheck' or 'Anchore'), and a fixed version from that analysis's
    ranges has it as fixed_by."""

    f = cpe_fields(ref)
    part, vendor, product, version = f[2], f[3], f[4], _unescape(f[5])

    # Whether NVD's dictionary has this exact version is answered offline by the local product index.
    # While the index isn't built yet, known is None and NVD is asked instead.
    #
    # allow_ranges is False for a secondary search candidate: a product that only counts when NVD's
    # dictionary has this exact version, so that a namesake with an unrelated version scheme can't
    # match through a broad range. Such a candidate is skipped when the dictionary lacks the version.

    known = products.has_version(":".join(f[:5]), version) if products.ready() else None
    if known is False and not allow_ranges:
        return [], "skipped"

    # Unless the index says the dictionary lacks the version, look up its CPE names there. If there
    # are any, fetch the CVEs of each (at most 20 names). NVD already matched the version; only drop
    # CVEs where the product is just a platform.

    names = cpe_names(ref, token) if known is not False else []
    if names:
        cands: dict[str, dict] = {}
        for cpe_name in names[:20]:
            for c in _cve_objects({"cpeName": cpe_name}, token):
                cands.setdefault(c.get("id", ""), c)
        hits = [c for c in cands.values() if cve_affects(c, part, vendor, product, None, name)]
        method = "dictionary"
    elif not allow_ranges:
        return [], "skipped"
    else:
        # Otherwise fetch every CVE of the product and check the version against each CVE's affected
        # ranges here (cve_affects): VulnCheck's mirror doesn't support NVD's version-range query
        # parameters. A first request with one result per page gives the total; when there are none at
        # all, a dictionary lookup tells an unknown product ID from a product without CVEs.

        base = ":".join(f[:5])
        total = int(vulncheck.nvd_get("cves/2.0", {"virtualMatchString": base, "resultsPerPage": 1}, token)
                    .get("totalResults") or 0)
        if not total and not cpe_count(base, token):
            return [], "unknown product"
        if total > PRODUCT_SCAN_LIMIT:
            return [], "too many to scan"

        hits = [c for c in _cve_objects({"virtualMatchString": base}, token)
                if cve_affects(c, part, vendor, product, version, name)] if total else []
        method = "version ranges" if total else "no CVEs for product"

    out = []
    for c in hits:
        if c.get("id"):
            fixed, fixed_by = _nvd_fixed(c, part, vendor, product, version, name)
            out.append({"id": c["id"], "severity": _nvd_severity(c), "description": _nvd_summary(c),
                        "fixed": fixed, "fixed_by": fixed_by})

    # The exploited CVEs NVD hasn't analysed whose analysis (VulnCheck's or Anchore's, see
    # _unanalysed) covers this version, unless already found. Their ranges are that analysis's, so a
    # fixed version taken from them is marked with its name rather than NVD.

    found = {c["id"] for c in out}
    for c in _unanalysed(vendor, product):
        if c["id"] not in found and cve_affects(c, part, vendor, product, version, name):
            fixed, fixed_by = _nvd_fixed(c, part, vendor, product, version, name)
            out.append({"id": c["id"], "severity": _nvd_severity(c), "description": _nvd_summary(c),
                        "fixed": fixed, "fixed_by": c["analysis"] if fixed_by == "NVD" else fixed_by,
                        "analysis": c["analysis"]})
    return out, method

def _nvd_fixed(cve: dict, part: str, vendor: str, product: str, version: str, name: str) -> tuple[str, str]:

    """The fixed versions a CVE record gives for this product version, comma-separated like Trivy's
    fixed versions, and where they come from: ('7.13.7', 'NVD'), ('2.580, 2.568.3', 'vendor'), or
    ('', '') when the record gives none.

    NVD: the versionEndExcluding of each affected range that covers the version ('2.426.3, 2.442' when
    ranges of two release lines cover it). The ranges are evaluated here even when NVD's dictionary
    lookup matched the CVE, because that lookup doesn't say which range matched.

    vendor: when no range gives one (a range given only as versionEndIncluding, or a list of single
    versions), the vendor's own data in the record's `affected` section, for this product (by product
    ID or by name), in the standard CVE form: a version from which the product is unaffected, to the
    end ('lessThan': '*') or to the end of its release line ('2.426.*'). Only versions above this one
    count. Other forms, such as Atlassian's '8.5.5 to 8.5.17', are free text and ignored."""

    nvd = [m["versionEndExcluding"] for m in affecting_items(cve, part, vendor, product, version, name)
           if m.get("versionEndExcluding")]
    if nvd:
        return ", ".join(dict.fromkeys(nvd)), "NVD"

    key, words = f":{vendor}:{product}:", " ".join(re.findall(r"[a-z0-9]+", product.lower()))
    fixes = []
    for a in cve.get("affected") or []:
        for d in a.get("affectedData") or []:
            if not (any(key in c for c in d.get("cpes") or [])
                    or " ".join(re.findall(r"[a-z0-9]+", str(d.get("product", "")).lower())) == words):
                continue
            for v in d.get("versions") or []:
                fv, until = str(v.get("version", "")), str(v.get("lessThan", ""))
                if v.get("status") == "unaffected" and re.fullmatch(r"\d+(\.\d+)*", fv) and \
                   (until == "*" or until.endswith(".*")) and core.vcmp(fv, version) > 0:
                    fixes.append(fv)
    return (", ".join(dict.fromkeys(fixes)), "vendor") if fixes else ("", "")

def _nvd_summary(cve: dict) -> str:

    """The first sentence of a CVE record's English description, on one line, or '' when it has none.
    A sentence ends at a full stop followed by white space, so '2.4.49' doesn't end one.

    Many descriptions open with what the product is ('Redis is an in-memory database that persists on
    disk.'). A first sentence of the form '<name> is a/an/the ...' that says nothing about a flaw is
    skipped, and the next one used."""

    text = next((d.get("value", "") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    sentences = re.findall(r".+?\.(?=\s|$)", text.strip(), re.S)
    if len(sentences) > 1 and re.match(r"\S.{0,80}? (is|are) (an?|the) ", sentences[0]) and \
       not re.search(r"vulnerab|attack|exploit|allow|overflow|inject|bypass|flaw|issue|bug", sentences[0], re.I):
        sentences.pop(0)
    return " ".join((sentences[0] if sentences else text).split())

def _nvd_severity(cve: dict) -> str:

    """A CVE record's severity from its newest CVSS version (4.0, 3.1, 3.0, then 2), or 'UNKNOWN'."""

    m = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        if m.get(key):
            return str(m[key][0].get("cvssData", {}).get("baseSeverity", "UNKNOWN")).upper()
    if m.get("cvssMetricV2"):
        return str(m["cvssMetricV2"][0].get("baseSeverity", "UNKNOWN")).upper()
    return "UNKNOWN"

# Matching by name finds a product's CVEs through NVD's product data (`configurations`). Many
# exploited CVEs have none yet, and the NVD mirror's product searches can't find those, so
# product_cves also matches the product against another analysis of the KEV CVEs NVD hasn't
# analysed: VulnCheck's own (`vcConfigurations` in its NVD mirror's records, paid data, used with
# VULNCHECK_PAID on) and Anchore's (ANCHORE_URL: open data, CC0, in NVD's format). VulnCheck's covers
# most of those CVEs and Anchore's about a third as many, nearly all of them VulnCheck's too; so with
# VULNCHECK_PAID on a CVE uses VulnCheck's analysis where there is one and Anchore's otherwise, and
# without it Anchore's alone. Both are made by analysts and not checked against NVD's dictionary,
# so they're used only where NVD has no configurations.
#
# Those records are kept in KEV_STORE, as {CVE: {fetched (Unix time), analysed (whether NVD's record
# has configurations), record (only when it hasn't: id, vcConfigurations, metrics, descriptions,
# affected, and anchore: Anchore's configurations, [] when it has none, missing when it couldn't be
# asked)}}. Only refresh_kev_store writes it, run by the nightly report: atomically, and under a file
# lock next to it, which other containers' refreshes wait for. Readers need no lock. _store_memo
# holds, with the file's modification time so the file is only read again after a refresh, an index
# per mode (_ANALYSES: for paid data on and off, the analyses to use in order of preference, each its
# name and the record's field) of the unanalysed records by the vendor and product their analysis
# marks vulnerable.

KEV_STORE = Path(os.environ.get("DATA_DIR", "/data")) / "cache" / "vulncheck-kev-cves.json"
STORE_RECHECK_SECONDS = 7 * 86400
ANCHORE_URL = "https://raw.githubusercontent.com/anchore/nvd-data-overrides/main/data/{year}/{cve}.json"
_ANALYSES = {True: (("VulnCheck", "vcConfigurations"), ("Anchore", "anchore")), False: (("Anchore", "anchore"),)}
_store_memo: dict = {}

def refresh_kev_store(kev: dict, token: str, log=print) -> None:

    """Fetch the records of the KEV CVEs the store lacks, and again those NVD hadn't analysed when
    they were fetched more than STORE_RECHECK_SECONDS ago (NVD, VulnCheck or Anchore may have
    analysed them since) or whose Anchore answer is missing. Six CVEs are fetched at once, which
    vulncheck.vulncheck_get's throttle still spaces; the first fill, one request for each KEV CVE,
    takes several minutes. It uses only VulnCheck's free NVD mirror and Anchore's open data, so it runs on any
    token. An error stops the fetching and is logged, keeping the records fetched before it; the file
    is never left partly written."""

    KEV_STORE.parent.mkdir(parents=True, exist_ok=True)
    with open(KEV_STORE.with_suffix(".lock"), "w") as lockf:
        fcntl.flock(lockf, fcntl.LOCK_EX)
        store = json.loads(KEV_STORE.read_text()) if KEV_STORE.exists() else {}
        now = time.time()
        todo = sorted(c for c in kev if c not in store
                      or (not store[c]["analysed"] and (now - store[c]["fetched"] > STORE_RECHECK_SECONDS
                                                        or "anchore" not in store[c]["record"])))
        if not todo:
            return

        # The pool's map yields records in order; after an error, the requests not yet started are
        # cancelled.

        log(f"fetching {len(todo)} KEV CVE records from VulnCheck's NVD mirror and Anchore...")
        pool = ThreadPoolExecutor(max_workers=6)
        done = 0
        try:
            for cve, entry in zip(todo, pool.map(lambda c: _store_entry(c, token), todo)):
                store[cve] = entry
                done += 1
        except Exception as e:
            log(f"warning: fetching KEV CVE records stopped after {done} of {len(todo)}: {e}")
        finally:
            pool.shutdown(cancel_futures=True)

        if done:
            core.atomic_write(KEV_STORE, json.dumps(store), 0o644)
        log(f"KEV CVE records: {done} fetched, {sum(not e['analysed'] for e in store.values())} of "
            f"{len(store)} not analysed by NVD")

def _store_entry(cve: str, token: str) -> dict:

    """A KEV_STORE entry for a CVE, from its record in VulnCheck's NVD mirror (not kept in
    vulncheck.vulncheck_get's cache, which would hold thousands of large records for nothing) and,
    when NVD hasn't analysed it, Anchore's analysis."""

    d = vulncheck.vulncheck_get("/rest/json/cves/2.0", {"cveId": cve}, token, cache=False)
    rec = ((d.get("vulnerabilities") or [{}])[0].get("cve")) or {}
    entry = {"fetched": int(time.time()), "analysed": bool(rec.get("configurations"))}
    if not entry["analysed"]:
        entry["record"] = {"id": cve, **{k: rec.get(k) for k in ("vcConfigurations", "metrics", "descriptions",
                                                                  "affected")}}
        anchore = _anchore(cve)
        if anchore is not None:
            entry["record"]["anchore"] = anchore
    return entry

def _anchore(cve: str) -> list | None:

    """Anchore's configurations for a CVE, [] when it has none (most CVEs: no file), or None when it
    couldn't be asked, so that the next refresh asks again. Only the CVE ID is sent."""

    url = ANCHORE_URL.format(year=cve.split("-")[1], cve=cve)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": core.USER_AGENT}), timeout=30) as r:
            return (json.load(r).get("cve") or {}).get("configurations") or []
    except urllib.error.HTTPError as e:
        return [] if e.code == 404 else None
    except (OSError, ValueError):
        return None

def _unanalysed(vendor: str, product: str) -> list[dict]:

    """The stored records of KEV CVEs NVD hasn't analysed whose analysis marks this vendor and product
    vulnerable, the analysis chosen as _ANALYSES says for the current VULNCHECK_PAID setting. Each has
    that analysis as `configurations`, so that cve_affects and _nvd_fixed read them as they read NVD's,
    and its name in `analysis`. [] while there's no store."""

    try:
        mtime = KEV_STORE.stat().st_mtime
    except FileNotFoundError:
        return []

    # Two threads may both read a new file; each stores complete indexes, so either result is right.

    if _store_memo.get("index", (None,))[0] != mtime:
        indexes: dict[bool, dict] = {paid: {} for paid in _ANALYSES}
        for e in json.loads(KEV_STORE.read_text()).values():
            rec = e.get("record") or {}
            for paid, analyses in _ANALYSES.items():
                name, field = next(((n, f) for n, f in analyses if rec.get(f)), (None, None))
                if not name:
                    continue
                r = {**rec, "configurations": rec[field], "analysis": name}
                for key in {tuple(cpe_fields(m.get("criteria", ""))[3:5]) for cfg in r["configurations"]
                            for node in cfg.get("nodes") or [] for m in node.get("cpeMatch") or [] if m.get("vulnerable")}:
                    indexes[paid].setdefault(key, []).append(r)
        _store_memo["index"] = (mtime, indexes)
    return _store_memo["index"][1][vulncheck.paid_on()].get((vendor, product), [])
