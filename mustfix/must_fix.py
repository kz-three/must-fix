#!/usr/bin/env python3

"""Build the must-fix report (runs inside the scheduler container).

Checks, against the VulnCheck KEV list of actively exploited CVEs:
  - this host's OS packages (its os-release and package database mounted under /host/root)
  - the software list Markdown file, if configured (mounted at /config/software.md)
  - every package list LAN hosts have submitted to the API (/data/inventories)
  - with SCAN_CONTAINERS on, the images of the Docker containers running on this host, through the
    Docker proxy (DOCKER_PROXY_SOCKET)

  python3 must_fix.py                     # run now
  python3 must_fix.py --reuse-hours 20    # do nothing if the latest report is newer than that
  python3 must_fix.py --skip-host         # all but this host's packages and software list

Writes /data/reports/must-fix-<UTC time>.{json,md} and copies them to latest.{json,md}, then deletes
the dated reports older than REPORT_KEEP_DAYS days.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import json
import os
import re
import sys
import time
from pathlib import Path

# Make the other must-fix modules, which sit next to this file, importable however it's started.

sys.path.insert(0, str(Path(__file__).resolve().parent))
import checks  # noqa: E402
import containers  # noqa: E402
import core  # noqa: E402
import exploitation  # noqa: E402
import inventory  # noqa: E402
import matching  # noqa: E402
import products  # noqa: E402
import reporting  # noqa: E402
import software_list  # noqa: E402

# Paths inside the scheduler container. HOST_ROOT holds read-only mounts of the host's
# /etc/os-release and package database, each at its path on the host (the package database's is
# HOST_PKG_DB in .env); the hostname is a read-only mount of the host's own file, and the software
# list is the file SOFTWARE_LIST_PATH names (see docker-compose.yml). Each path can be overridden
# through the environment.

DATA = Path(os.environ.get("DATA_DIR", "/data"))
REPORTS, INVENTORIES, KEV_DIR = DATA / "reports", DATA / "inventories", DATA / "kev"
HOST_ROOT = Path(os.environ.get("HOST_ROOT", "/host/root"))
HOST_HOSTNAME = Path(os.environ.get("HOST_HOSTNAME_FILE", "/host/hostname"))
SOFTWARE_LIST = Path(os.environ.get("SOFTWARE_LIST", "/config/software.md"))

# Whether reports also list CRITICAL CVEs that have a fix but aren't known to be exploited (on unless
# REPORT_CRITICAL is false). Exploited CVEs are what must be patched first, but these need patching
# too, and leaving them out would make the must-fix list look like all that needs doing.

REPORT_CRITICAL = os.environ.get("REPORT_CRITICAL", "true").strip().lower() not in ("0", "false", "no", "off")

def log(msg: str) -> None:

    """Print a line to stdout; when scheduler.py runs this script, that's the scheduler's log."""

    print(msg, flush=True)

def env_num(name: str, default: float) -> float:

    """A number from the environment, or `default` when the variable is unset, empty or not a number."""

    try:
        return float(os.environ.get(name) or default)
    except ValueError:
        return default

def this_host_name() -> str:

    """This host's name in the report: HOST_NAME if set, else the first label of the host's hostname
    file. A name that doesn't match inventory.HOST_RE, the rule for submitted host names, becomes
    'this-host'."""

    name = os.environ.get("HOST_NAME", "").strip()
    if not name and HOST_HOSTNAME.is_file():
        name = HOST_HOSTNAME.read_text().strip().split(".")[0]
    return name if inventory.HOST_RE.match(name or "") else "this-host"

def scan_this_host(host: str, kev: dict, token: str) -> dict:

    """This host's report: its OS packages, scanned by Trivy, plus the software list. A part that
    can't be checked (an OS Trivy has no security data for, no packages found, a folder instead of a
    software list file) adds a warning to the report instead."""

    rows, sources, warnings, os_name, coverage = [], [], [], None, None

    # The OS packages: Trivy reads the package database under HOST_ROOT as the distribution and
    # release that the host's os-release names. Only systems in checks.parse_os's list are scanned,
    # because Trivy reports no findings, rather than an error, for one it has no security data for
    # (such as Fedora). No packages at all means HOST_PKG_DB names the wrong folder.

    osr = (HOST_ROOT / "etc" / "os-release").read_text()
    try:
        os_id, os_ver = checks.parse_os(osr)
    except inventory.InventoryError:
        name = inventory.parse_os_release(osr).get("PRETTY_NAME") or "unknown"
        warnings.append(f"This host's OS ({name}) isn't one Trivy has security data for, so its packages weren't "
                        "checked.")
    else:
        log(f"[{host}] scanning OS packages ({os_id} {os_ver})...")
        os_rows, packages = inventory.scan_rootfs(HOST_ROOT, f"{os_id}/{os_ver}")
        rows += os_rows
        os_name = f"{os_id} {os_ver}"
        sources.append(f"{packages} OS packages")
        if not packages:
            warnings.append("No packages were found in the host's package database; check HOST_PKG_DB in .env.")

    # The software list. Entries without a Match but with a version are identified by name search,
    # which needs the NVD product index: it's built first if it's missing or more than a week old
    # (blocking, a minute or two), then every entry is classified again by checks.resolve_items.
    # An empty file means no software list.

    if SOFTWARE_LIST.is_dir():
        warnings.append("SOFTWARE_LIST_PATH points to a folder, not a file; the software list was skipped.")
    elif SOFTWARE_LIST.is_file() and SOFTWARE_LIST.stat().st_size:
        items = software_list.parse_software_list(SOFTWARE_LIST.read_text(errors="replace"))
        if any(not i["match"] and i["version"] for i in items):
            products.ensure_index(log)
            items = checks.resolve_items([{k: i[k] for k in ("name", "version", "match")} for i in items], token)

        log(f"[{host}] checking {len(items)} software list entries...")
        list_rows, coverage = software_list.scan_software_list(items, token)
        rows += list_rows
        sources.append(f"{len(items)} software list entries")
        if not items:
            warnings.append("The software list has no table with Software and Version columns.")

    return reporting.build_host_report(host, rows, kev, source="this host: " + (", ".join(sources) or "nothing scanned"),
                                       os_name=os_name, warnings=warnings, software_list=coverage,
                                       include_critical=REPORT_CRITICAL)

def scan_inventories(local_host: str, kev: dict, errors: list[str]) -> list[dict]:

    """Reports for the package lists LAN hosts submitted through api.py: /data/inventories/<host>.txt
    (dpkg inventory format) or <host>.sbom.json. Lists older than STALE_DAYS get a warning. A list
    that can't be scanned, has an invalid host name or carries this host's own name adds a line to
    `errors` instead of a report."""

    reports = []
    if not INVENTORIES.is_dir():
        return reports
    stale_days = env_num("STALE_DAYS", 7)

    for path in sorted(INVENTORIES.iterdir()):
        if path.name.endswith(".txt"):
            host, kind = path.name[:-4], "dpkg"
        elif path.name.endswith(".sbom.json"):
            host, kind = path.name[:-10], "sbom"
        else:
            continue
        if not inventory.HOST_RE.match(host):
            errors.append(f"Skipped a package list with an invalid host name: {path.name}")
            continue
        if host == local_host:
            errors.append(f"Skipped the submitted package list named '{host}': that's this host's name")
            continue

        # The file's modification time is when the list was received. One bad list shouldn't stop
        # the report, so a failure only adds an error line.

        age_days = (time.time() - path.stat().st_mtime) / 86400
        received = time.strftime("%Y-%m-%d %H:%M", time.gmtime(path.stat().st_mtime)) + " UTC"
        log(f"[{host}] scanning submitted package list ({kind}, received {received})...")
        try:
            doc, info = inventory.load_inventory(host, path.read_bytes(), kind)
            rows = inventory.scan_sbom(doc)
        except Exception as e:
            errors.append(f"{host}: could not scan its package list: {e}")
            continue

        warnings = []
        if age_days > stale_days:
            warnings.append(f"Package list is {age_days:.0f} days old; this host hasn't re-submitted recently.")
        reports.append(reporting.build_host_report(host, rows, kev, source="submitted package list",
                                                   os_name=info.get("os"), inventory_time=received, warnings=warnings,
                                                   include_critical=REPORT_CRITICAL))
    return reports

def scan_images(kev: dict, errors: list[str]) -> list[dict]:

    """Reports for the images of the Docker containers running on this host (containers.running, with
    CONTAINER_EXCLUDE applied), one per image however many containers use it, each scanned by Trivy
    through the Docker proxy (inventory.scan_image). An image's report is the host 'image <name>', the
    name being the reference Docker lists for its first container, shortened when it's pinned by digest
    (containers.running: image debian:12), with the keys container_image (the full reference), containers (their names), registry_digest (whether a newer image
    can be pulled, or it must be rebuilt) and java_checked (SCAN_CONTAINER_JAVA), which its section uses.
    A proxy that can't be asked adds one line naming its socket file to `errors`, and an image that can't
    be scanned a line of its own, instead of a report."""

    try:
        images = containers.running(os.environ.get("CONTAINER_EXCLUDE", ""))
    except Exception as e:
        errors.append(f"running containers: couldn't ask the Docker proxy at {containers.SOCKET} "
                      f"(DOCKER_PROXY_SOCKET): {e}")
        return []

    reports = []
    for image in images:
        host = f"image {image['name']}"
        log(f"[{host}] scanning the image of {', '.join(image['containers'])}...")
        try:
            rows = inventory.scan_image(image["id"])
        except Exception as e:
            errors.append(f"{host}: could not scan the image: {e}")
            continue
        report = reporting.build_host_report(host, rows, kev, include_critical=REPORT_CRITICAL,
                                             source="running containers: " + ", ".join(image["containers"]))
        report.update(container_image=image["reference"], containers=image["containers"],
                      registry_digest=image["registry_digest"], java_checked=inventory.java_on())
        reports.append(report)
    return reports

def prune_reports(reports: Path, keep_days: float, now: dt.datetime) -> None:

    """Delete the dated reports in `reports`, must-fix-<UTC time>.json and .md as main names them,
    whose time in the name is more than keep_days before `now` (a UTC datetime); keep_days 0 or less
    keeps them all. latest.json, latest.md and any other file stay."""

    if keep_days <= 0:
        return
    for path in reports.glob("must-fix-*"):
        m = re.fullmatch(r"must-fix-(\d{8}-\d{4})\.(json|md)", path.name)
        stamp = dt.datetime.strptime(m.group(1), "%Y%m%d-%H%M").replace(tzinfo=dt.timezone.utc) if m else None
        if stamp and now - stamp > dt.timedelta(days=keep_days):
            path.unlink(missing_ok=True)

def main() -> int:

    """One report run. Exit status 1 when another run holds the lock, or when there were errors and
    no host could be reported at all; otherwise 0. An exception, such as having no KEV data at all,
    ends the run with a traceback."""

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reuse-hours", type=float, default=0,
                    help="exit without scanning if the latest report is newer than this")
    ap.add_argument("--skip-host", action="store_true", help="skip this host's packages and software list")
    args = ap.parse_args()

    # --reuse-hours is for the Claude Code run that scheduler.py starts after the nightly report: its
    # must-fix skill begins by running this script, and can reuse the report just written instead of
    # scanning everything again.

    for d in (REPORTS, INVENTORIES, KEV_DIR):
        d.mkdir(parents=True, exist_ok=True)
    latest_json = REPORTS / "latest.json"
    if args.reuse_hours and latest_json.exists():
        age_h = (time.time() - latest_json.stat().st_mtime) / 3600
        if age_h < args.reuse_hours:
            log(f"Reusing the report from {age_h:.1f} hours ago: {latest_json}")
            return 0

    # One run at a time (nightly, manual, or started by Claude Code's must-fix skill): an exclusive
    # lock on /data/.lock, which isn't waited for. The file stays open, and so locked, until this
    # process exits.

    lock = open(DATA / ".lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("Another must-fix run is in progress; try again later.")
        return 1

    token = os.environ.get("VULNCHECK_API_TOKEN", "")
    host = this_host_name()
    errors: list[str] = []
    kev, kev_meta = exploitation.load_kev(KEV_DIR, token, env_num("KEV_MAX_AGE_HOURS", 12), log)
    log(f"VulnCheck KEV: {kev_meta['cves']} exploited CVEs")

    # Bring the store of KEV CVE records up to date first, so that matching by name also finds the
    # exploited CVEs NVD hasn't analysed, through VulnCheck's analysis (VULNCHECK_PAID) or Anchore's
    # (matching.KEV_STORE). Only this run fills it; the MCP server and the API read it.

    if token:
        matching.refresh_kev_store(kev, token, log)

    # This host first, unless --skip-host; if its scan fails, that's an error line and the run goes on
    # with the submitted lists. Then, with SCAN_CONTAINERS on, the images of the running containers;
    # with it off, the Docker proxy isn't asked at all.

    hosts = []
    if not args.skip_host:
        try:
            hosts.append(scan_this_host(host, kev, token))
        except Exception as e:
            errors.append(f"{host}: scan failed: {e}")
    hosts += scan_inventories(host, kev, errors)
    if os.environ.get("SCAN_CONTAINERS", "").strip().lower() in ("1", "true", "yes", "on"):
        hosts += scan_images(kev, errors)

    # Changes since the previous report, per host that was in it: exploited findings are compared as
    # (packages, CVE) pairs, and the CVE IDs that are new, and the number resolved, are recorded.

    previous = {}
    if latest_json.exists():
        try:
            previous = {h["host"]: h for h in json.loads(latest_json.read_text())["hosts"]}
        except (ValueError, KeyError):
            pass

    changes = {}
    for h in hosts:
        if h["host"] in previous:
            cur, old = reporting.finding_keys(h), reporting.finding_keys(previous[h["host"]])
            new_ids = sorted({k.split("|")[1] for k in cur - old})
            changes[h["host"]] = {"new": len(new_ids), "new_ids": new_ids,
                                  "resolved": len({k.split("|")[1] for k in old - cur})}

    # The report goes to dated files and to latest.{json,md}. Each file is written atomically, so the
    # MCP server and Claude never read a partly written report.

    stamp = time.strftime("%Y%m%d-%H%M", time.gmtime())
    report = {
        "generated_at": core.now_iso(), "kev": kev_meta, "hosts": hosts, "changes": changes, "errors": errors,
        "files": {"md": str(REPORTS / f"must-fix-{stamp}.md"), "json": str(REPORTS / f"must-fix-{stamp}.json"),
                  "latest_md": str(REPORTS / "latest.md")},
    }

    md = reporting.render_report_markdown(report)
    data = json.dumps(report, indent=1)
    for path, content in ((report["files"]["json"], data), (report["files"]["md"], md),
                          (latest_json, data), (REPORTS / "latest.md", md)):
        core.atomic_write(Path(path), content)

    # Keep the dated reports of the last REPORT_KEEP_DAYS days (7 by default; 0 keeps all).

    prune_reports(REPORTS, env_num("REPORT_KEEP_DAYS", 7), dt.datetime.now(dt.timezone.utc))

    log("")
    for h in hosts:
        c = h["counts"]
        log(f"{h['host']}: {c['must_fix_actions']} must-fix updates ({c['must_fix_cves']} exploited CVEs), "
            f"{c['exploited_no_fix_cves']} exploited with no fix")
    for e in errors:
        log(f"ERROR: {e}")
    log(f"Report: {REPORTS / 'latest.md'}")
    return 1 if errors and not hosts else 0

if __name__ == "__main__":
    sys.exit(main())
