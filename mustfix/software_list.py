"""The entries of a software list: the Markdown table of software and versions that must_fix.py reads
(see software.example.md), and the hand-written lists given to checks.check_software.

- classify_software turns an entry into a package URL (checked by Trivy) or a CPE (looked up in NVD
  through matching.product_cves), or says why it can't be checked.
- scan_software_list checks classified entries: their findings, and the report's coverage table.

Terms used in this module:
- finding (row): one CVE affecting one package or product, a dict with inventory.ROW_FIELDS' keys
- CPE name: NVD's identifier for a product version, cpe:2.3:<part>:<vendor>:<product>:<version>:...
  (13 colon-separated fields); a product ID is its first five fields, cpe:2.3:<part>:<vendor>:<product>

Python 3.10+ standard library only.
"""

from __future__ import annotations

import re
import subprocess
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor

import inventory
import matching
import products

# Match column values that name a package ecosystem, mapped to that ecosystem's package URL type.
# _NAME_COLS and _MATCH_COLS are the accepted header names (lower case) of the name and Match columns;
# the version column must be called Version.

ECOSYSTEMS = {
    "npm": "npm", "pypi": "pypi", "pip": "pypi", "maven": "maven", "golang": "golang", "go": "golang",
    "cargo": "cargo", "crates": "cargo", "gem": "gem", "rubygems": "gem", "nuget": "nuget",
    "composer": "composer", "hex": "hex", "pub": "pub", "conan": "conan", "cocoapods": "cocoapods",
    "swift": "swift",
}
_NAME_COLS = ("software", "name", "package", "product")
_MATCH_COLS = ("match", "type", "id", "identifier")

def _md_cells(line: str) -> list[str] | None:

    """The cells of a Markdown table row (a line starting with '|'), with surrounding spaces and
    backticks removed; None for any other line."""

    s = line.strip()
    if not s.startswith("|"):
        return None
    return [c.strip().strip("`").strip() for c in s.strip("|").split("|")]

def parse_software_list(text: str) -> list[dict]:

    """Read every Markdown table that has Software/Name and Version columns (plus an optional
    Match column). Everything else in the file is ignored. See software.example.md.

    Returns one classified item per row with a name (see classify_software); `line` is the row's
    line number in the file."""

    items, cols = [], None
    for n, line in enumerate(text.splitlines(), 1):
        cells = _md_cells(line)

        # A line that isn't a table row ends the current table.

        if cells is None:
            cols = None
            continue

        # The first row of a table is its header: note the positions of the name, Version and Match
        # columns. A table without name and Version columns is marked False, so its rows are skipped.

        if cols is None:
            low = [c.lower() for c in cells]
            find = lambda names: next((i for i, c in enumerate(low) if c in names), None)
            name_i, ver_i, match_i = find(_NAME_COLS), find(("version",)), find(_MATCH_COLS)
            cols = (name_i, ver_i, match_i) if name_i is not None and ver_i is not None else False
            continue

        # Skip the rows of a table marked False, the separator row (only '-', ':' and spaces) and rows
        # without a name; a missing cell reads as empty.

        if cols is False or all(set(c) <= set("-: ") for c in cells):
            continue
        get = lambda i: cells[i] if i is not None and i < len(cells) else ""
        if get(cols[0]):
            items.append(classify_software(get(cols[0]), get(cols[1]), get(cols[2]), n))
    return items

def _cpe_escape(v: str) -> str:

    """Escape the characters with a special meaning in a CPE name (colon, backslash, '*', '?' and '!')
    with a backslash."""

    return re.sub(r"([:\\*?!])", r"\\\1", v)

def _ecosystem_purl(eco: str, name: str, version: str) -> str | None:

    """The package URL for a package of an ecosystem, or None for a Maven name that isn't
    group:artifact. Name parts and the version are percent-encoded; an npm scope (@scope/pkg) and a
    Go module path keep their structure, and PyPI names are normalised as PyPI does (runs of '-', '_'
    and '.' become '-', lower case)."""

    q = urllib.parse.quote
    v = q(version, safe="")

    if eco == "maven":
        if ":" not in name:
            return None
        group, artifact = name.split(":", 1)
        return f"pkg:maven/{q(group, safe='')}/{q(artifact, safe='')}@{v}"

    if eco == "npm" and name.startswith("@") and "/" in name:
        scope, pkg = name[1:].split("/", 1)
        return f"pkg:npm/%40{q(scope, safe='')}/{q(pkg, safe='')}@{v}"

    if eco == "golang":
        return f"pkg:golang/{q(name, safe='/')}@{v}"
    if eco == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return f"pkg:{eco}/{q(name, safe='')}@{v}"

def classify_software(name: str, version: str, match: str, line: int = 0) -> dict:

    """Turn one software entry into an item: kind 'purl' (a package URL, checked by Trivy) or 'cpe' (a
    full CPE name, looked up in NVD) with that reference in `ref`, or a result starting with
    'not checked:' that says why the entry can't be checked.

    The Match value can be a package URL (the version is added when it has none), a CPE (completed to
    13 fields, with the entry's version in the version field unless the CPE already has one), an
    ecosystem name from ECOSYSTEMS, or empty. An entry without a version is never checked."""

    item = {"name": name, "version": version, "match": match, "line": line,
            "kind": None, "ref": None, "result": None}
    m = match.strip()

    if not version:
        item["result"] = "not checked: no version"
    elif m.startswith("pkg:"):
        base, sep, rest = m.partition("?")
        ref = m if "@" in base else f"{base}@{urllib.parse.quote(version, safe='')}{sep}{rest}"
        item.update(kind="purl", ref=ref)
    elif m.lower().startswith("cpe:2.3:"):

        # A CPE needs at least part, vendor and product. A version already in it is kept; otherwise the
        # entry's version is inserted, escaped. Missing trailing fields become '*'.

        parts = m.split(":")
        if len(parts) < 5 or not parts[3] or not parts[4]:
            item["result"] = "not checked: CPE must be at least cpe:2.3:<part>:<vendor>:<product>"
        else:
            if len(parts) > 5 and parts[5] not in ("", "*", "-"):
                full = parts
            else:
                full = parts[:5] + [_cpe_escape(version)] + parts[6:]
            full += ["*"] * (13 - len(full))
            item.update(kind="cpe", ref=":".join(full[:13]))
    elif m.lower() in ECOSYSTEMS:
        ref = _ecosystem_purl(ECOSYSTEMS[m.lower()], name, version)
        if ref:
            item.update(kind="purl", ref=ref)
        else:
            item["result"] = "not checked: Maven entries need the name as group:artifact"
    elif not m:
        item["result"] = "not checked: no Match given"
    else:
        item["result"] = f"not checked: unknown Match {m!r}"
    return item

def _norm(name: str) -> str:

    """A package name in comparable form: the last path or group segment (after '/' or ':'),
    percent-decoded, with runs of '-', '_' and '.' turned into '-', in lower case. Used to match
    Trivy's package names to software list entries."""

    return re.sub(r"[-_.]+", "-", re.split(r"[/:]", urllib.parse.unquote(name))[-1]).lower()

def scan_software_list(items: list[dict], token: str) -> tuple[list[dict], list[dict]]:

    """Package URLs are scanned by Trivy; CPEs are looked up in NVD. Returns (rows, coverage).

    Sets each item's result. coverage has one entry per item for the report's coverage table: name,
    version, how it was matched (display_match, set for entries identified by name, else the Match
    value), the result, and guessed: the guessed name of an entry checked as one (see
    checks.resolve_items), which reports show apart rather than in that table, or None."""

    rows: list[dict] = []

    # All package URLs go into one SBOM, so Trivy runs once for the whole list.

    purl_items = [i for i in items if i["kind"] == "purl"]
    if purl_items:
        root = str(uuid.uuid4())
        comps = []
        for r in sorted({i["ref"] for i in purl_items}):

            # Trivy matches most ecosystems on the component name, so it must be the full package
            # name (e.g. golang.org/x/net, @scope/pkg), not just the last path segment.

            name_part, _, version = r.split("?")[0].split("#")[0].rpartition("@")
            name = urllib.parse.unquote(name_part.split("/", 1)[1]) if "/" in name_part else name_part
            comps.append({"bom-ref": r, "type": "library", "name": name,
                          "version": urllib.parse.unquote(version), "purl": r})
        doc = inventory.cyclonedx("software list", comps, [{"ref": root, "dependsOn": []}], root)

        # Each package entry's result counts its distinct CVEs, matching Trivy's package name and
        # installed version to the entry's package URL name and version. A Trivy failure or timeout
        # marks every package entry with the error rather than failing the whole list.

        try:
            prow = inventory.scan_sbom(doc)
            for r in prow:
                r["path"] = "software list"
            rows += prow

            counts: dict[tuple, set] = {}
            for r in prow:
                counts.setdefault((_norm(r["pkg"]), r["installed"]), set()).add(r["id"])
            for i in purl_items:
                n = len(counts.get((_norm(i["ref"].split("@")[0]), i["version"]), ()))
                i["result"] = f"checked: {n} known CVEs" if n else "checked: no known CVEs"
        except (RuntimeError, subprocess.TimeoutExpired) as e:
            for i in purl_items:
                i["result"] = f"error: {e}"[:200]

    # Product entries: NVD lookups in parallel, six at a time; vulncheck.nvd_get's throttle still
    # spaces the requests of all threads.

    cpe_items = [i for i in items if i["kind"] == "cpe"]
    with ThreadPoolExecutor(max_workers=6) as pool:
        for item_rows in pool.map(lambda i: _check_cpe_item(i, token), cpe_items):
            rows += item_rows

    coverage = [{"name": i["name"], "version": i["version"], "match": i.get("display_match") or i["match"],
                 "result": i["result"], "guessed": i.get("guessed")} for i in items]
    return rows, coverage

def _check_cpe_item(i: dict, token: str) -> list[dict]:

    """Look up one product entry in NVD; sets i['result'] and returns its finding rows. An entry can
    have several candidate products (i['refs'] = [(ref, primary)]); each CVE records which product
    it came from, so a wrong namesake is easy to spot."""

    if not token:
        i["result"] = "not checked: no VulnCheck token"
        return []

    # An entry whose Match column held a CPE has only `ref`, which counts as primary: matched by range
    # when NVD's dictionary doesn't have the version.

    refs = [r if isinstance(r, tuple) else (r, True) for r in (i.get("refs") or [i["ref"]])]
    by_id: dict[str, dict] = {}
    per_product: list[str] = []
    methods = set()
    release_line = False

    # Check every candidate. per_product lists 'vendor:product (N)' for the coverage table, adding how
    # many of the N came from VulnCheck's or Anchore's analysis, and by_id merges CVEs found through several
    # candidates, recording each product ID they came from. Network and API errors are reported per
    # entry: one ends this entry's check, not the whole list.
    #
    # release_line: a candidate was checked by range for a version that NVD's dictionary only knows
    # longer forms of (0.58, where NVD lists 0.58.1 and later). Ranges count missing parts as zero,
    # so it was checked as 0.58.0, which may not be the release installed.

    try:
        for ref, primary in refs:
            hits, method = matching.product_cves(ref, token, allow_ranges=primary, name=i["name"])
            methods.add(method)
            base = ":".join(matching.cpe_fields(ref)[:5])
            if method == "version ranges" and products.has_sub_versions(base, i["version"]):
                release_line = True
            if method != "skipped":
                other = [c["analysis"] for c in hits if c.get("analysis")]
                per_product.append(f"{base.split(':', 3)[3]} ({len(hits)}"
                                   + (", by version range" if method == "version ranges" else "")
                                   + "".join(f", {other.count(a)} from {a}'s analysis" for a in dict.fromkeys(other))
                                   + ")")
            for c in hits:
                by_id.setdefault(c["id"], {**c, "via": []})["via"].append(base)
    except Exception as e:
        i["result"] = f"error: {e}"[:200]
        return []

    # The entry counts as checked when at least one candidate was really looked up; otherwise the
    # result says why none could be.

    checked = methods & {"dictionary", "version ranges", "no CVEs for product"}
    if checked:
        n = len(by_id)
        v = i["version"]
        i["result"] = (f"checked: {n} CVEs in NVD" if n else "checked: no CVEs in NVD") + \
                      (f" [{'; '.join(per_product)}]" if per_product else "") + \
                      (f"; {v} was read as {v}.0, but NVD lists {v}.x releases: give the full version for an "
                       "exact result" if release_line else "")
    elif "too many to scan" in methods:
        i["result"] = ("not checked: this version isn't in NVD's dictionary and the product has too many "
                       "CVEs to check by range")
    elif methods == {"skipped"}:
        i["result"] = "not checked: no candidate product in NVD knows this version"
    else:
        i["result"] = "not checked: product ID not found in NVD (check it with find_product)"

    # One finding row per CVE, titled with the first sentence of NVD's description. `fixed` is what the
    # CVE record gives (see matching._nvd_fixed), often nothing, and these rows also carry where it
    # comes from (`fixed_by`, which Trivy's rows don't have); the 'product' class makes the report
    # treat the row as an action either way (see reporting._actionable). A CVE found through several
    # candidates keeps the fixed version of the first.

    return [{"target": "software list", "class": "product", "type": "cpe", "id": c["id"],
             "pkg": i["name"], "path": "via " + ", ".join(dict.fromkeys(c["via"])), "installed": i["version"],
             "fixed": c["fixed"], "fixed_by": c["fixed_by"], "status": "see vendor", "severity": c["severity"],
             "title": c["description"]}
            for c in by_id.values()]
