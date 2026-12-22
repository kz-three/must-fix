#!/usr/bin/env python3

"""must-fix MCP server (streamable HTTP), for Claude Code and other MCP clients. It serves HTTPS when a
certificate is configured (see tls.context), and plain HTTP otherwise.

Tools:   check_packages, get_upload_url, check_software, cve_details, find_product, remember_product,
         forget_product, get_host_report, help
Prompts: host-report, help   (in Claude Code: /mcp__must-fix__host-report, /mcp__must-fix__help)

Every request needs  Authorization: Bearer <token>  with a user's own token (users.py), except /health,
answered only for the machine itself, and /upload/<ticket> (the single-use ticket from get_upload_url
authorises that one upload); anything else gets a bare 401 (auth.py), and an address that gets too
many is banned, its connections reset before TLS (bans.py). So is a new connection from an address
that already holds too many (bans.py), and a connection whose TLS handshake, request headers or
request body don't arrive in time is closed (slowclients.py). Each user has a role. An admin
may do everything; a user may not use get_host_report, remember_product or forget_product, and gets
cve_details without the section on the server's own machines, because those show the server's
nightly report or change the name map that every check and that report use. Each user may run RATE_LIMIT
checks a minute (ratelimit.py). At most MCP_CONCURRENT_SCANS package lists (check_packages and uploads)
are scanned at once; others wait for a place, and are refused as busy after SCAN_WAIT seconds. Checked
lists aren't stored; only remember_product and forget_product change something: the name map.

The MCP Python SDK's MCPServer handles the protocol. auth.Auth wraps its ASGI app: it checks the token,
puts the user in the request's scope, where the tools read it (_user), and answers /health and passes
live upload links to handle_upload itself. Blocking work (the KEV download, Trivy scans, NVD lookups,
EPSS scores, package indexes) runs in worker threads through anyio.to_thread.run_sync, so the event
loop keeps serving other requests meanwhile.
"""

from __future__ import annotations

import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
from pathlib import Path

import anyio
import uvicorn
from pydantic import BaseModel, Field

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.transport_security import TransportSecuritySettings

# Make the other must-fix modules, which sit next to this file, importable however it's started.

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth  # noqa: E402
import bans  # noqa: E402
import checks  # noqa: E402
import cve_info  # noqa: E402
import exploitation  # noqa: E402
import inventory  # noqa: E402
import name_map  # noqa: E402
import products  # noqa: E402
import ratelimit  # noqa: E402
import reporting  # noqa: E402
import slowclients  # noqa: E402
import tls  # noqa: E402
import vulncheck  # noqa: E402

# Settings from the container environment.

VULNCHECK_TOKEN = os.environ.get("VULNCHECK_API_TOKEN", "")
DATA = Path(os.environ.get("DATA_DIR", "/data"))
KEV_MAX_AGE = float(os.environ.get("KEV_MAX_AGE_HOURS") or 12)

# Limits: 5 MB for a package list, pasted or uploaded, and 500 entries for check_software. KEV_LOCK
# serialises loading the KEV list (see get_kev).

MAX_TEXT = 5 * 1024 * 1024
MAX_ITEMS = 500
KEV_LOCK = threading.Lock()

def _concurrent_scans() -> int:

    """MCP_CONCURRENT_SCANS from the environment, 2 when unset or empty: a whole number of at least 1,
    or the server doesn't start."""

    value = os.environ.get("MCP_CONCURRENT_SCANS") or "2"
    try:
        n = int(value)
    except ValueError:
        n = 0
    if n < 1:
        raise ValueError(f"MCP_CONCURRENT_SCANS must be a whole number of at least 1, got {value!r}")
    return n

# The places for package-list scans (check_packages and uploads), which scan a whole OS package list
# with Trivy and take memory that grows with its size: at most MCP_CONCURRENT_SCANS at once, so that a
# burst of large lists can't take the container past MCP_MEMORY_LIMIT. A check waits
# for a place at most SCAN_WAIT seconds (see _scan_place), read at each wait; BUSY is the answer to a
# check refused for that. check_software isn't queued: its Trivy part covers only the language
# packages of a hand-written list, and most of its time goes to NVD lookups, which would hold a place
# for minutes.

SCANS = anyio.Semaphore(_concurrent_scans())
SCAN_WAIT = 300
BUSY = "error: the server is busy with other scans; try again in a few minutes"

# Upload tickets from get_upload_url: {ticket: {expires, os, label, include_critical, user (the email
# of the user who asked for it), attempts, busy}}. They live only in this process's memory, so a
# restart invalidates them. UPLOAD_LOCK guards every access, because tool calls and uploads run
# concurrently. A ticket is valid for UPLOAD_TTL seconds.

UPLOADS: dict[str, dict] = {}
UPLOAD_LOCK = threading.Lock()
UPLOAD_TTL = 600

# Optional base URL for upload links (MCP_PUBLIC_URL), e.g. https://must-fix.example.com behind an
# HTTPS reverse proxy. Without it, a link uses the Host header of the get_upload_url request.

PUBLIC_URL = os.environ.get("MCP_PUBLIC_URL", "").rstrip("/")

# Whether the server serves HTTPS (see tls.context), decided at start; upload links use the same
# scheme.

HTTPS = tls.TLS_CERT.exists()

# Tool metadata that lets Claude Code accept results of up to 200,000 characters, so a long report
# isn't cut short.

RESULT_META = {"anthropic/maxResultSizeChars": 200000}

# The server's instructions, which MCP clients pass to the model when it connects. Claude Code accepts
# about 4,000 characters, so keep the text under that.

INSTRUCTIONS = """\
must-fix checks software lists against VulnCheck KEV (vulnerabilities known to be exploited in the wild) \
and reports what must be patched, plus critical-severity issues with fixes.

- Output from a package manager (apt list --installed, dpkg -l, dpkg-query, rpm -qa, apk info -v / apk list -I, \
pip freeze, npm ls): use check_packages with the text as-is. For OS packages also pass os (e.g. "ubuntu 22.04"); \
if you don't know it, ask the user (they can run `cat /etc/os-release` on that machine).
- A long package list saved in a file (more than ~100 lines): don't paste it into check_packages. Call \
get_upload_url, then send the file with the curl command it returns; the response is the report.
- A hand-written or informal list ("nginx 1.18, Jenkins 2.441"): use check_software with one item per entry. \
Name each item as NVD would (vendor + product), using what you know: a FortiGate runs "Fortinet FortiOS", \
httpd is "Apache HTTP Server". Every plausible NVD product is checked; the report says which, and the Match \
column of its coverage table says how sure the match is: a name map or an identify exact match is settled, an \
identify inference or a search is a guess. When a guessed entry produced exploited CVEs, or an entry came back \
unmatched, call find_product, show the user its candidates and ask which product they mean; save the answer with \
remember_product and check again. Delete a wrong mapping with forget_product.
- Package lists from systems Trivy doesn't cover (e.g. OpenWrt): check_packages / get_upload_url with that \
os still work; packages are then matched by upstream name.
- The must-fix report for the server's own host (from its daily scan): get_host_report.
- What a CVE does, how serious it is or what happens if it isn't patched: cve_details. Give its evidence; don't \
answer from memory.
- Checking whether a machine has some software: read-only commands only; never install, start or change anything.
- What must-fix can do, how to use it or where its data comes from: call help and show its guide; for how \
it works in detail, call help with detailed.

Present the report's tiers in its order and keep them clearly apart: 1) must patch now (exploited, fix available) \
and 2) exploited with no fix yet, in the report's order (strongest evidence first), giving for each CVE how strong \
the evidence of exploitation is, as the report gives it: ransomware use and families, botnets, when exploitation was \
last reported, threat actors, VulnCheck canary sightings, exploitation reports, exploits and what they do, CISA KEV, \
since when it's on VulnCheck KEV, and say whether the report used VulnCheck exploit intelligence or free data; 3) likely to be exploited, giving each CVE's \
EPSS score and percentile and calling it an estimate, not evidence; 4) critical with a fix: only how many there are \
and which update fixes them, saying the full list with descriptions is available on request; you have it in the \
report already. Give the fixed versions, and say which entries couldn't be checked. Show the uncertain \
identifications apart, each with what it was taken as, never merged into the tiers, and ask the user to confirm \
them; if one is wrong, check again with the right name or save it with remember_product. \
In tiers 1 to 3, keep every CVE and fixed version the report gives, with the version's source (NVD, VulnCheck, Anchore or vendor). If you think one is \
wrong, or that it applies only to another product or edition (e.g. "confluence_data_center only"), say so instead of \
dropping or changing it. Wherever you list CVEs, give each one's short description from the report. \
Always pass on the report's "Also found but not listed" counts, and offer to list those CVEs (check_software with \
include_all).

The reports are complete as they are: they already combine Trivy, NVD and VulnCheck KEV. Answer from them \
without calling other vulnerability tools or MCP servers, unless the user asks for more detail on a specific CVE."""

server = MCPServer(name="must-fix", title="must-fix", version="1.0", instructions=INSTRUCTIONS)

def log(msg: str) -> None:

    """Print a timestamped line to stdout, the container log (docker logs must-fix-mcp). Tool calls are
    logged with the user's email, the address the request came from (_who) and their key arguments, never
    tokens or list contents."""

    print(time.strftime("%Y-%m-%d %H:%M:%S ") + msg, flush=True)

def get_kev():

    """The KEV list as ({CVE ID: KEV details}, metadata), refreshed from VulnCheck when the copy in
    /data/kev is older than KEV_MAX_AGE hours. KEV_LOCK makes concurrent requests wait for one
    refresh instead of downloading it several times."""

    with KEV_LOCK:
        return exploitation.load_kev(DATA / "kev", VULNCHECK_TOKEN, KEV_MAX_AGE, log)

def render(report: dict, kev_meta: dict, title: str) -> str:

    """A host report as the Markdown a tool returns: a title, what "must patch" means with the size and
    download time of the KEV list used and which VulnCheck data the report used, what the exploitation
    evidence's short words mean when the report lists an exploited CVE (reporting.evidence_note), then the
    report."""

    note = reporting.evidence_note([report])
    return (f"# Must-fix check: {title}\n\n"
            "Must patch = installed version affected by a CVE that VulnCheck reports as exploited in the wild "
            f"(VulnCheck KEV, {kev_meta['cves']} CVEs, downloaded {kev_meta['file_time'][:16].replace('T', ' ')} UTC, "
            f"{reporting.data_used([report])})."
            "\n\n" + (note + "\n\n" if note else "") + reporting.render_host_markdown(report))

# One entry of check_software's items. The field descriptions become part of the tool's input schema,
# which the client's model reads; a class docstring would become part of it too.

class SoftwareItem(BaseModel):
    name: str = Field(description="Software or package name as written, e.g. 'nginx', 'Jenkins', 'requests'")
    version: str = Field(description="Installed version, e.g. '1.18.0'")
    match: str = Field(default="", description=(
        "Optional. How to look it up: an ecosystem (npm, pypi, maven, golang, cargo, gem, nuget, composer) "
        "for packages; a package URL (pkg:...); or an NVD product ID (cpe:2.3:a:<vendor>:<product>). "
        "Leave empty to let the server identify common products."))

# The tools. The model sees each decorator's description and the parameters' Field descriptions, so
# they must stay accurate; the descriptions are given there rather than as docstrings. A parameter
# named os shadows the os module inside its function. Each tool takes the request's Context, which the
# SDK passes in and leaves out of the tool's parameters, to find the user (_user). The checks
# (check_packages, get_upload_url, check_software, cve_details, find_product) start by counting
# against the user's rate limit (_limited); the admins' tools start by refusing other users
# (_admin_only).
#
# check_packages: package-manager output pasted into the conversation. Its scan holds one of the
# SCANS places (_scan_place), from loading the KEV list to the finished report.

@server.tool(meta=RESULT_META, description=(
    "Check package-manager output for software that must be patched. Paste the output unchanged: "
    "apt list --installed, dpkg -l, dpkg-query -W, rpm -qa, apk info -v, apk list -I, pip freeze, npm ls. "
    "OS packages are matched with the distro's own security notices, so `os` is needed for them "
    "(e.g. 'ubuntu 22.04', 'debian 12', 'rocky 9', 'alpine 3.20', or the text of /etc/os-release). "
    "Returns a Markdown must-fix report. For long lists saved in a file, use get_upload_url instead: "
    "it's much faster because the list doesn't have to pass through the conversation."))
async def check_packages(
    text: str = Field(description="The package list exactly as printed by the package manager"),
    os: str = Field(default="", description="OS and version of the machine the list came from, e.g. 'ubuntu 22.04'"),
    label: str = Field(default="", description="Optional name for the machine, used as the report title"),
    include_critical: bool = Field(default=True, description="Also list critical-severity issues with fixes "
                                                             "that aren't known to be exploited"),
    ctx: Context = None,
) -> str:
    if refused := _limited(ctx, "check_packages"):
        return refused
    if len(text) > MAX_TEXT:
        return f"error: the list is larger than {MAX_TEXT // 1048576} MB"
    who = _who(ctx)
    title = _label(label, "pasted package list")
    if not await _scan_place(who, "check_packages"):
        return BUSY
    started = time.time()

    # Input errors (InventoryError) go back to the model as they are, so it can fix the input or ask
    # the user; anything else is logged and reported without details.

    try:
        kev, kev_meta = await anyio.to_thread.run_sync(get_kev)
        report = await anyio.to_thread.run_sync(
            lambda: checks.check_packages(text, os, title, kev, VULNCHECK_TOKEN, include_critical))
    except inventory.InventoryError as e:
        return f"error: {e}"
    except Exception as e:
        log(f"{who} check_packages failed: {e}")
        return "error: the check failed on the server; see the must-fix mcp container log"
    finally:
        SCANS.release()

    log(f"{who} check_packages: {len(text.splitlines())} lines, os={os!r}, "
        f"{report['counts']['must_fix_actions']} must-patch, {time.time() - started:.1f}s")
    return render(report, kev_meta, title)

# check_software: a hand-written list of names and versions, identified by name in NVD unless an
# entry's match says otherwise.

@server.tool(meta=RESULT_META, description=(
    "Check a hand-written or informal software list (name + version per entry) for software that must "
    "be patched. Common products (nginx, Jenkins, Confluence, OpenSSL, FortiOS, Chrome, 7-Zip, ...) are "
    "identified automatically; packages can be given with an ecosystem in `match`. Returns a Markdown "
    "must-fix report including how each entry was matched and which couldn't be checked."))
async def check_software(
    items: list[SoftwareItem] = Field(description="One item per software entry"),
    label: str = Field(default="", description="Optional name for the machine or list, used as the report title"),
    include_critical: bool = Field(default=True, description="Also list critical-severity issues with fixes "
                                                             "that aren't known to be exploited"),
    include_all: bool = Field(default=False, description=(
        "Also list every other CVE found (any severity, not known to be exploited), with fixed versions and "
        f"descriptions; at most the {reporting.MAX_OTHER_CVES} most severe. Use when the user asks for all CVEs; "
        "the report gets much longer")),
    ctx: Context = None,
) -> str:
    if refused := _limited(ctx, "check_software"):
        return refused
    if not items:
        return "error: no items given"
    if len(items) > MAX_ITEMS:
        return f"error: more than {MAX_ITEMS} items; split the list"
    who = _who(ctx)
    title = _label(label, "software list")
    started = time.time()

    try:
        kev, kev_meta = await anyio.to_thread.run_sync(get_kev)
        report = await anyio.to_thread.run_sync(lambda: checks.check_software(
            [i.model_dump() for i in items], title, kev, VULNCHECK_TOKEN, include_critical, include_all=include_all))
    except Exception as e:
        log(f"{who} check_software failed: {e}")
        return "error: the check failed on the server; see the must-fix mcp container log"

    log(f"{who} check_software: {len(items)} items, {report['counts']['must_fix_actions']} must-patch, "
        + ("all CVEs listed, " if include_all else "") + f"{time.time() - started:.1f}s")
    return render(report, kev_meta, title)

# get_upload_url: a single-use URL for sending a package list file with curl, so a long list doesn't
# pass through the conversation. The check runs when the file arrives (handle_upload). For an OS whose
# plug-in names a list command (checks.list_command), the reply names it first, so a client that doesn't
# know the OS learns how to list its packages.

@server.tool(description=(
    "Get a single-use upload URL (valid 10 minutes) for checking a package list that is saved in a file. "
    "Then run the returned curl command with the file's path; the HTTP response is the Markdown must-fix "
    "report. Same formats as check_packages. Use this instead of check_packages for long lists. For a system "
    "Trivy doesn't cover (e.g. OpenWrt), call it with the os before fetching the list: the reply names the "
    "command that lists that system's packages, when the server knows one."))
async def get_upload_url(
    os: str = Field(default="", description="OS and version of the machine the list came from, e.g. 'ubuntu 22.04'"),
    label: str = Field(default="", description="Optional name for the machine, used as the report title"),
    include_critical: bool = Field(default=True, description="Also list critical-severity issues with fixes "
                                                             "that aren't known to be exploited"),
    ctx: Context = None,
) -> str:
    if refused := _limited(ctx, "get_upload_url"):
        return refused
    who = _who(ctx)

    # The OS's list command is looked up in a worker thread: it reads the distribution's data file.

    command = await anyio.to_thread.run_sync(lambda: checks.list_command(os))

    # Expired tickets are dropped first, and at most 100 may be pending, so repeated calls can't fill
    # memory. The ticket is 24 random bytes, URL-safe.

    ticket = secrets.token_urlsafe(24)
    now = time.time()
    with UPLOAD_LOCK:
        for k in [k for k, v in UPLOADS.items() if v["expires"] < now]:
            del UPLOADS[k]
        if len(UPLOADS) >= 100:
            return "error: too many pending uploads; try again in a few minutes"
        UPLOADS[ticket] = {"expires": now + UPLOAD_TTL, "os": os, "include_critical": include_critical,
                           "label": _label(label, "uploaded package list"), "user": _user(ctx)["email"],
                           "attempts": 0}

    # The address the client used to reach this server, with the scheme it serves, so the upload URL
    # works from its machine. The Host header must look like a host name or address (and port),
    # because it ends up in the curl command the model is told to run.

    host = ((ctx.headers if ctx else None) or {}).get("host", "")
    host = host if re.fullmatch(r"[A-Za-z0-9.:\[\]-]{1,100}", host) else ""
    scheme = "https" if HTTPS else "http"
    base = PUBLIC_URL or (f"{scheme}://{host}" if host else f"{scheme}://<must-fix server>:8091")
    url = f"{base}/upload/{ticket}"

    # The reply starts with the OS's list command, when it has one. With HTTPS, it also says what the
    # server's TLS needs (tls.context's profile; keep the two in step), because a curl that can't do TLS
    # 1.3 fails at the handshake without saying why.

    log(f"{who} get_upload_url: os={os!r} label={label!r}")
    tls_note = ("This server accepts only TLS 1.3, with key exchange on X25519MLKEM768 or P-384. A curl that "
                "can't do TLS 1.3, such as Windows 10's built-in curl.exe, fails at the handshake: use one "
                "built on OpenSSL 1.1.1 or later instead, e.g. in WSL.\n\n") if HTTPS else ""
    listing = (f"List the installed packages on that system with:\n  {command}\nand save the output to a file.\n\n"
               if command else "")
    return (listing + f"Upload URL (single use, valid {UPLOAD_TTL // 60} minutes):\n{url}\n\n"
            f"Send the file with:\n  curl -sS --data-binary @\"<path to file>\" \"{url}\"\n\n" + tls_note +
            "The response is the must-fix report in Markdown; show it to the user. If it says the OS is "
            "needed, re-send with the OS added to the URL, e.g. \"" + url + "?os=ubuntu%2022.04\".")

# cve_details: how serious given CVEs are, so that the user can judge what not patching them risks.
# Duplicate IDs are dropped; the order is kept. Only admins get the section on which of the server's
# own machines have each CVE, since it shows the server's nightly report.

@server.tool(meta=RESULT_META, description=(
    "How serious CVEs are, for judging what not patching them risks: whether and how each is exploited in "
    "the wild (VulnCheck KEV, CISA, exploitation reports and, with paid data, ransomware, botnets and threat "
    "actors with dates, canary and honeypot sightings), how weaponised (exploits, their maturity, commercial "
    "ones, dates, the most dangerous by name), what an attacker gains and under which conditions "
    "(description, CVSS in words, CISA's assessment), EPSS, advisory and patch links, and, for admins, which "
    "machines in the server's nightly report have it (so the whole report isn't needed for that). Use it when "
    "the user asks what a CVE does, how serious it is or what happens if they don't patch; don't answer from "
    f"memory. Up to {cve_info.MAX_CVE_DETAILS} CVEs per call."))
async def cve_details(
    cves: list[str] = Field(description="CVE IDs, e.g. ['CVE-2021-44228']"),
    ctx: Context = None,
) -> str:
    if refused := _limited(ctx, "cve_details"):
        return refused
    ids = list(dict.fromkeys(c.strip().upper() for c in cves if c.strip()))
    if not ids:
        return "error: no CVE IDs given"
    if len(ids) > cve_info.MAX_CVE_DETAILS:
        return f"error: more than {cve_info.MAX_CVE_DETAILS} CVEs; ask for them in batches"
    user = _user(ctx)
    log(f"{_who(ctx)} cve_details: {len(ids)} CVEs")
    try:
        kev, _ = await anyio.to_thread.run_sync(get_kev)
        return await anyio.to_thread.run_sync(
            lambda: cve_info.cve_details(ids, kev, VULNCHECK_TOKEN, machines=user["role"] == "admin"))
    except Exception as e:
        log(f"{_who(ctx)} cve_details failed: {e}")
        return "error: the lookup failed on the server; see the must-fix mcp container log"

# find_product: free-text search of NVD's product dictionary, and verification of up to ten proposed
# product IDs.

@server.tool(description=(
    "Search NVD's product dictionary by free text (like apt search) to find the NVD product ID (CPE) for "
    "a software name, e.g. to use as `match` in check_software when an entry came back unmatched. Shows "
    "ranked products with titles and whether NVD knows the given version. Can also verify candidate IDs "
    "you propose (cpe:2.3:<a|o|h>:<vendor>:<product>)."))
async def find_product(
    name: str = Field(description="Software name or words, e.g. 'confluence', 'wpa supplicant'"),
    version: str = Field(default="", description="Optional version, to show which products know it"),
    candidates: list[str] = Field(default_factory=list, description="Optional candidate NVD product IDs to verify"),
    ctx: Context = None,
) -> str:
    if refused := _limited(ctx, "find_product"):
        return refused
    log(f"{_who(ctx)} find_product: name={name!r} version={version!r} candidates={candidates[:10]}")
    return await anyio.to_thread.run_sync(
        lambda: checks.find_product(name, candidates[:10], VULNCHECK_TOKEN, version))

# remember_product: save a name map entry (software name to NVD product IDs, at most five), tagged as
# made by Claude in a desktop session. name_map.set_mapping refuses IDs that aren't in the local NVD
# product index. It reads that index and takes the map's file lock, so it runs in a worker thread.
# Admins only, as forget_product is: a mapping changes every later check, everyone's, and the nightly
# report.

@server.tool(description=(
    "Save which NVD product(s) a software name refers to, so future checks (yours, the nightly report, "
    "other users) identify it directly. Use after an entry came back unmatched and you found the right "
    "product with find_product, e.g. 'FortiGate' -> cpe:2.3:o:fortinet:fortios. IDs are verified against "
    "NVD's dictionary before saving. Admins only."))
async def remember_product(
    name: str = Field(description="The software name as people write it, e.g. 'FortiGate'"),
    product_ids: list[str] = Field(description="NVD product IDs, e.g. ['cpe:2.3:o:fortinet:fortios']"),
    ctx: Context = None,
) -> str:
    if refused := _admin_only(ctx, "remember_product"):
        return refused
    ok, msg = await anyio.to_thread.run_sync(lambda: name_map.set_mapping(name, product_ids[:5], "claude (desktop)"))
    log(f"{_who(ctx)} remember_product: {msg}")
    return msg if ok else f"error: {msg}"

# forget_product: delete a name map entry, such as a wrong one, so the name is identified by search
# again. name_map.remove takes the map's file lock and rewrites the file, so it runs in a worker thread.
# must-fix's own (shipped) entries can't be deleted: the answer says to override one with
# remember_product instead.

@server.tool(description=(
    "Delete a saved name mapping (from remember_product or by hand), so future checks "
    "identify the name by search again. Use when a mapping is wrong; find_product shows a name's mapping. "
    "must-fix's own mappings can't be deleted, only overridden with remember_product. Admins only."))
async def forget_product(
    name: str = Field(description="The software name whose mapping to delete, e.g. 'FortiGate'"),
    ctx: Context = None,
) -> str:
    if refused := _admin_only(ctx, "forget_product"):
        return refused
    removed = await anyio.to_thread.run_sync(lambda: name_map.remove(name))
    own = not removed and name_map.shipped(name)
    log(f"{_who(ctx)} forget_product: {name_map.key(name)!r} "
        + ("removed" if removed else "shipped with must-fix, not deleted" if own else "not mapped"))
    if removed:
        return f"removed the mapping for {name_map.key(name)!r}"
    if own:
        return (f"error: {name_map.key(name)!r} is in must-fix's own name map, which can't be deleted; to check it as "
                "other products, save them with remember_product")
    return f"error: {name_map.key(name)!r} isn't mapped"

# get_host_report: the latest report of the nightly run (must_fix.py in the scheduler container).
# Admins only: it shows the server's own machines and what they lack.

@server.tool(meta=RESULT_META, description=(
    "Get the latest must-fix report produced by the server's daily scan: the server's own host, any LAN "
    "machines that submit package lists to it and, when the server scans them, the images of its running "
    "containers (each a section named 'image <reference>'). Optionally only one host's section. Admins only."))
async def get_host_report(
    host: str = Field(default="", description="Optional: only this host's section"),
    ctx: Context = None,
) -> str:
    if refused := _admin_only(ctx, "get_host_report"):
        return refused
    log(f"{_who(ctx)} get_host_report: host={host!r}")
    return _host_report(host)

# The host-report prompt, offered by Claude Code as /mcp__must-fix__host-report. As with the tools, its
# description is given in the decorator.

@server.prompt(name="host-report", description="Show the must-fix list for the must-fix server's host")
def host_report_prompt() -> str:
    return ("Use the must-fix server's get_host_report tool to fetch the latest must-fix report. Summarise "
            "each host tier by tier as the server's instructions describe (exploited first, with the KEV "
            "evidence; then likely to be exploited, with EPSS scores), with fixed versions and commands, "
            "and say when the report was produced.")

# help: the guide to what must-fix can do, for a user who asks in their own words ("what can must-fix
# do?"); the help prompt below gives the same guide as a slash command. With detailed, the full
# description of how must-fix works instead: DESCRIPTION.md, mounted read-only at DESCRIPTION (see
# docker-compose.yml), because the image holds only the mustfix folder.

DESCRIPTION = Path("/docs/DESCRIPTION.md")

@server.tool(name="help", description=(
    "A guide to what must-fix can do, with example requests, and how it works (its data sources). Call it "
    "when the user asks what must-fix is, what it can do, how to use it or where its data comes from, and "
    "show the guide as it is, without shortening it. With detailed, the full description of how must-fix "
    "works instead, for when the user wants more depth."))
async def help_tool(
    detailed: bool = Field(default=False, description=(
        "True for the full description of how must-fix works: its data sources, how they're combined, "
        "Claude's role and the difficult parts")),
    ctx: Context = None,
) -> str:
    log(f"{_who(ctx)} help: detailed={detailed}")
    return DESCRIPTION.read_text() if detailed else _help_text()

# The help prompt, offered by Claude Code as /mcp__must-fix__help: the same guide.

@server.prompt(name="help", description="What must-fix can do, with example requests, and how it works")
def help_prompt() -> str:
    return "Show the user this guide as it is, without shortening it:\n\n" + _help_text()

def _help_text() -> str:

    """The guide to what must-fix can do, with example requests, and how it works. The parts that
    depend on VULNCHECK_PAID are chosen at each call, so it describes what this server actually does."""

    paid = vulncheck.paid_on()
    return "\n".join([
        "# must-fix",
        "",
        "must-fix tells you which of your software has vulnerabilities that attackers are exploiting, and what to "
        "update first. This server uses " + ("VulnCheck's paid data." if paid else "VulnCheck's free data."),
        "",
        "## Check software",
        "",
        "- **A machine's packages:** \"Check these packages with must-fix, it's Ubuntu 22.04:\", then paste the output "
        "of `apt list --installed`, `dpkg-query -W`, `rpm -qa`, `apk list -I`, `pip freeze` or `npm ls`.",
        "- **A saved package list:** \"What must I patch in C:\\Users\\me\\vm-packages.txt? It's Debian 12.\" The file "
        "goes straight to the server, so long lists are quick.",
        "- **Software by name:** \"What must I patch? nginx 1.18.0, Jenkins 2.441, FortiOS 7.2.4\". Give versions.",
        "- **Every CVE found,** not only the urgent ones: add \"and list all CVEs\".",
        "",
        "## How serious is it?",
        "",
        "- \"How serious is CVE-2026-123158 for me?\", or after a check, \"What happens if I don't patch these?\": "
        "whether and how each CVE is exploited in the wild, how weaponised its exploits are, what an attacker "
        "gains and under which conditions, which of the machines in the nightly report have it (for admins), "
        "and links to the fix.",
        "",
        "## Find the right product",
        "",
        "- \"Use must-fix's find_product to look up OpenSSH 9.6p1\": the candidate products, which ones a check would "
        "use, and whether NVD knows that version.",
        "- \"Remember that FortiGate means Fortinet FortiOS\", or \"Forget the must-fix mapping for FortiGate\" (for "
        "admins). A saved name applies to every later check, including the nightly report.",
        "",
        "## Reports",
        "",
        "- `/mcp__must-fix__host-report`, or \"Show the must-fix report for <host>\": the server's nightly report "
        "(for admins).",
        "",
        "## How it works",
        "",
        "- **Distribution and language packages** are checked by Trivy against each distribution's own security data "
        "(Ubuntu, Debian, Red Hat family, Amazon Linux, SUSE, Photon OS, Azure Linux, Alpine) and the package "
        "advisories (PyPI, npm, Maven...). Distributions often fix a bug without changing the version; Trivy knows this.",
        "- **Everything else is matched by name:** must-fix finds the NVD product (the name map, then "
        + ("VulnCheck's product identification, then " if paid else "") + "a search of NVD's product dictionary, and "
        "for a system whose packagers name each package's product, such as OpenWrt, that product too) and "
        "checks the version against NVD's CVE records, read through VulnCheck's copy of NVD, plus "
        + ("VulnCheck's own analysis, or else Anchore's open one, " if paid else "Anchore's open analysis ")
        + "of exploited CVEs NVD hasn't analysed yet.",
        "- **Exploited** means on VulnCheck KEV, VulnCheck's list of CVEs exploited in the wild, which includes CISA's. "
        + "Each one shows whether ransomware uses it, whether VulnCheck's decoy systems have seen attacks, whether "
          "a ready-made attack tool exists for it (a Metasploit module or a Nuclei template), and how many "
          "exploitation reports and " + ("exploits there are; VulnCheck's exploit intelligence adds which ransomware "
                                         "families and botnets use it, how many threat actors, and when exploitation "
                                         "was last reported." if paid else "public exploits there are."),
        "- **Likely to be exploited:** FIRST's EPSS, a daily estimate of the chance of exploitation in the next 30 "
        f"days; {exploitation.EPSS_THRESHOLD:.0%} or more is listed. It's an estimate, not evidence.",
        "- **Fixed versions** come from the distribution, NVD's version ranges, "
        + ("VulnCheck's or Anchore's ranges, " if paid else "Anchore's ranges, ") + "or the vendor's own data in the "
        "CVE record.",
        "- **Every night** the server checks its own packages, its software list, the machines that send their "
        "package lists and, where it's turned on, the images of its running containers; then, if it has a Claude "
        "credential, Claude writes an action plan, which proposes products for names search couldn't place, for an "
        "admin to save.",
        "",
        "## VulnCheck's paid plan",
        "",
        ("This server has it. Over the free plan it adds:" if paid else
         "This server uses the free plan. A paid plan (`VULNCHECK_PAID=true`) would add:"),
        "",
        "- **How each exploited CVE is exploited:** which ransomware families, botnets and threat actors use it "
        "and when they were last reported, which also refines the order of the exploited CVEs.",
        "- **How weaponised it is:** how many exploits exist, how mature they are, whether one is commercial, "
        "and the most dangerous by name.",
        "- **More exploited CVEs found:** VulnCheck's own analysis of exploited CVEs NVD hasn't analysed yet, "
        "about three times as many as Anchore's open analysis covers.",
        "- **Better matching of names:** VulnCheck's product identification before search.",
        "",
        "## Good to know",
        "",
        "- For software installed from a distribution's packages, send the package list rather than names.",
        "- Order: exploited first, then likely to be exploited, then critical with a fix; everything else is counted.",
        "- A match shown as \"inference\" or \"search\" is a guess; Claude asks you to confirm it when it matters.",
        "- A misspelt or misspaced name (\"Log4jj\", \"Open SSH\") is taken as the nearest name NVD knows, checked, and "
        "shown apart as an uncertain identification, never as certain.",
        "- Package lists are checked on this server; for checks by name, names and versions go to VulnCheck. Lists "
        "you check here aren't stored.",
        "",
        "For how must-fix works in detail (its data sources, how they're combined, Claude's role and the "
        "difficult parts), ask \"How does must-fix work in detail?\"",
    ])

def _user(ctx: Context) -> dict:

    """The user making this request, {'email', 'role'}, which auth.Auth put in the request's scope."""

    return ctx.request_context.request.state.user

def _who(ctx: Context) -> str:

    """The user making this request and the address it came from, as tool calls are logged: '<email> from
    <address>'. The address is the connection's own (main turns off uvicorn's reading of X-Forwarded-For),
    or 'unknown' when the request has none, as auth.deny words it."""

    client = ctx.request_context.request.client
    return f"{_user(ctx)['email']} from {client.host if client else 'unknown'}"

def _admin_only(ctx: Context, tool: str) -> str:

    """The error an admins' tool answers to another user, logged with their email and address (_who), or
    '' for an admin."""

    user = _user(ctx)
    if user["role"] == "admin":
        return ""
    log(f"{_who(ctx)} {tool}: refused, admins only")
    return f"error: only admins can use {tool}"

def _limited(ctx: Context, tool: str) -> str:

    """Count a check against the user's rate limit (ratelimit.allow): the error the tool answers when
    they're over it, logged with their email and address (_who), or '' when the check may run."""

    user = _user(ctx)
    if ratelimit.allow(user["email"]):
        return ""
    log(f"{_who(ctx)} {tool}: refused, rate limit")
    return f"error: rate limit reached: at most {ratelimit.LIMIT} checks a minute; try again in a minute"

async def _scan_place(who: str, what: str) -> bool:

    """Wait, at most SCAN_WAIT seconds, for one of the SCANS places. True with the place taken: the
    caller releases it once its scan is over. False when none came free in time, logged as '<who>
    <what>: refused, server busy'. The wait is in the event loop, so a waiting check holds none of
    anyio's worker threads; a wait that runs out takes no place (anyio's acquire gives back one granted
    as it's cancelled)."""

    with anyio.move_on_after(SCAN_WAIT):
        await SCANS.acquire()
        return True
    log(f"{who} {what}: refused, server busy")
    return False

def _label(label: str, default: str) -> str:

    """A user-supplied label made safe as a report title: only letters, digits, '_', spaces and
    . : @ ( ) -, at most 80 characters; `default` when nothing is left."""

    label = re.sub(r"[^\w .:@()-]", "", label or "").strip()[:80]
    return label or default

def _host_report(host: str) -> str:

    """The nightly report (/data/reports/latest.md, mounted read-only) with a line saying how old it
    is, or only the '## <host>' section of the given host. A report more than 26 hours old, a day plus
    some margin, gets a warning that the daily run may not be working."""

    path = DATA / "reports" / "latest.md"
    if not path.exists():
        return "No report yet: the server's daily scan hasn't run."
    text = path.read_text()

    age_h = (time.time() - path.stat().st_mtime) / 3600
    stamp = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(path.stat().st_mtime))
    note = f"_Report generated {stamp} ({age_h:.0f} hours ago)._\n\n"
    if age_h > 26:
        note += "> ⚠ This report is more than a day old; the daily scan may not be running.\n\n"

    # A host's section runs from its level-2 heading to the next level-2 heading (or the end). For an
    # unknown host, list the hosts: the level-2 headings other than report sections such as Summary,
    # including those of the images of running containers, whose name has a space ('image debian:12').

    if host:
        m = re.search(rf"^## {re.escape(host)}\s*$(.*?)(?=^## |\Z)", text, re.M | re.S)
        if not m:
            hosts = re.findall(r"^## (image \S+|\S+)\s*$", text, re.M)
            return note + f"No section for {host!r}. Hosts in the report: " + ", ".join(
                h for h in hosts if h != "Summary")
        return note + f"## {host}\n" + m.group(1).strip() + "\n"
    return note + text

def upload_live(ticket: str) -> bool:

    """Whether an upload ticket is live: issued by get_upload_url, not used up and not expired.
    auth.Auth passes only requests to a live ticket's link on to handle_upload."""

    with UPLOAD_LOCK:
        info = UPLOADS.get(ticket)
        return bool(info) and info["expires"] >= time.time()

async def handle_upload(scope, receive, send):

    """POST (or PUT) /upload/<ticket>: check an uploaded package list or SBOM with the OS, label and
    options stored in the ticket, and answer with the Markdown report.

    A ticket allows five attempts: a sixth, or any attempt after it has expired, is refused and deletes
    it. Otherwise only a successful check deletes it, so after an error the file can be corrected and
    sent again. Only one upload per ticket runs at a time: while one is being checked, others with the
    same ticket are refused with 409. A ticket that isn't live, which auth.Auth checked just before but
    which may have expired or been used up since, gets the bare 401 (auth.deny), as any unknown link
    does.

    Once its body has arrived, an upload waits for one of the SCANS places, as check_packages does,
    and holds it until its report is made. Refused as busy, it gets 503 and the ticket stays usable;
    the attempt counts, as one with an input error does.

    Its log lines start as a tool call's do (_who): with the email of the user who asked for the link and
    the address the upload came from, the connection's own or 'unknown'."""

    async def text(status: int, msg: str, ctype: bytes = b"text/plain; charset=utf-8"):
        await _respond(send, status, msg.encode(), ctype=ctype)

    if scope["method"] not in ("POST", "PUT"):
        return await text(405, "error: send the file with POST (curl --data-binary @file URL)\n")

    ticket = scope["path"][len("/upload/"):]
    with UPLOAD_LOCK:
        info = UPLOADS.get(ticket)
        if info and info["expires"] < time.time():
            UPLOADS.pop(ticket, None)
            info = None
        if info and info.get("busy"):
            return await text(409, "error: an upload with this URL is already being checked\n")
        if info:
            info["attempts"] += 1
            if info["attempts"] > 5:
                UPLOADS.pop(ticket, None)
                info = None
            else:
                info["busy"] = True
    if not info:
        return await auth.deny(scope, send, "unknown upload link")

    who = f"{info['user']} from {(scope.get('client') or ['unknown'])[0]}"

    # Read the body as the ASGI server delivers it, stopping once it exceeds MAX_TEXT.

    body, more = b"", True
    while more:
        msg = await receive()
        body += msg.get("body", b"")
        more = msg.get("more_body", False)
        if len(body) > MAX_TEXT:
            info["busy"] = False
            return await text(413, f"error: the file is larger than {MAX_TEXT // 1048576} MB\n")

    # Wait for a place among the scans; refused as busy, the ticket stays usable.

    if not await _scan_place(who, "upload"):
        info["busy"] = False
        return await text(503, BUSY + "\n")

    # ?os= in the URL overrides the OS given to get_upload_url, so a list rejected for lacking the OS
    # can be sent again with it.

    query = urllib.parse.parse_qs(scope.get("query_string", b"").decode("latin-1"))
    os_text = query.get("os", [info["os"]])[0]
    started = time.time()

    # A body starting with '{' is a CycloneDX or SPDX SBOM and goes straight to Trivy; anything else is
    # package-manager output, checked like check_packages. Input errors leave the ticket valid so the
    # upload can be corrected.

    try:
        kev, kev_meta = await anyio.to_thread.run_sync(get_kev)
        if inventory.detect_kind(body) == "sbom":
            report = await anyio.to_thread.run_sync(lambda: reporting.build_host_report(
                info["label"], inventory.scan_sbom(inventory.validate_sbom(body)), kev, source="uploaded SBOM",
                include_critical=info["include_critical"]))
        else:
            content = _decode(body)
            report = await anyio.to_thread.run_sync(lambda: checks.check_packages(
                content, os_text, info["label"], kev, VULNCHECK_TOKEN, info["include_critical"]))
    except inventory.InventoryError as e:
        info["busy"] = False
        return await text(400, f"error: {e}\n")
    except Exception as e:
        info["busy"] = False
        log(f"{who} upload failed: {e}")
        return await text(500, "error: the check failed on the server; see the must-fix mcp container log\n")
    finally:
        SCANS.release()

    with UPLOAD_LOCK:
        UPLOADS.pop(ticket, None)
    log(f"{who} upload: {len(body)} bytes, {report['counts']['must_fix_actions']} must-patch, "
        f"{time.time() - started:.1f}s")
    await text(200, render(report, kev_meta, info["label"]) + "\n", b"text/markdown; charset=utf-8")

def _decode(body: bytes) -> str:

    """Uploaded text: UTF-16 when it starts with a UTF-16 byte-order mark (e.g. a file saved by
    Windows tools), otherwise UTF-8, dropping a UTF-8 byte-order mark if there is one. Undecodable
    bytes become replacement characters."""

    if body[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return body.decode("utf-16", "replace")
    return body.decode("utf-8-sig", "replace")

async def _respond(send, status: int, body: bytes, ctype: bytes = b"application/json"):

    """Send a whole ASGI HTTP response: status, content type and the body."""

    await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", ctype)]})
    await send({"type": "http.response.body", "body": body})

def main():

    """Start the server on port 8091 (published as MCP_PORT in docker-compose.yml; with host networking,
    the host's own port 8091)."""

    # Load the KEV list now so the first check is quick; if it can't be downloaded yet, start anyway
    # and try again on the first request. Then build the NVD product search index in the background
    # if it's missing or more than a week old; checks by name say it's still being built until then.

    try:
        get_kev()
    except RuntimeError as e:
        log(f"warning: {e} (will retry on the first request)")
    products.ensure_index(log, background=True)

    # Every MCP request needs a user's token, which a DNS-rebinding page can't supply (/health from the
    # machine itself and single-use /upload/<ticket> URLs are the only exceptions), so the SDK's
    # localhost-only Host check is turned off to allow LAN hostnames and IPs. Stateless HTTP keeps no
    # MCP sessions, and answers are plain JSON rather than event streams.

    app = server.streamable_http_app(
        stateless_http=True, json_response=True, host="0.0.0.0",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
    ctx = tls.context() if HTTPS else None

    # uvicorn's server header would name it on every answer, the bare 401 included, so it's turned
    # off. So is its reading of X-Forwarded-For, which it trusts from 127.0.0.1 by default: the client
    # address auth.py checks, logs and bans is then always the connection's own, which a client can't
    # choose. Its HTTP protocol is slowclients.Protocol, which closes a connection whose request
    # headers or body don't arrive in time, and with HTTPS a TLS handshake gets
    # connections.TLS_HANDSHAKE_SECONDS.
    #
    # It serves on bans.listeners' sockets, IPv4 and, where the machine has it, IPv6, which reset a
    # banned address's connections, and those of an address that already holds too many, as they
    # accept them, before any TLS; the bans still in force are reloaded from their record first
    # (bans.restore), so a restart doesn't lift them. That relies on asyncio's own event loop accepting each connection by
    # calling the listening socket's accept() method, which it does but doesn't promise; uvloop, which
    # uvicorn would prefer if it were installed, accepts in C without calling it, so the loop is set
    # to asyncio.

    restored = bans.restore()
    if restored:
        log(f"{restored} bans still in force reloaded from {bans.HISTORY}")
    sockets = bans.listeners(8091)
    if ctx:
        slowclients.limit_tls_handshake()
    log(f"must-fix MCP server listening on :8091/mcp ({'HTTPS' if ctx else 'plain HTTP'}, "
        f"{'IPv4 and IPv6' if len(sockets) > 1 else 'IPv4 only'})")
    config = uvicorn.Config(auth.Auth(app, handle_upload, upload_live), log_level="warning", loop="asyncio",
                            http=slowclients.Protocol, server_header=False, proxy_headers=False,
                            ssl_context_factory=(lambda config, default: ctx) if ctx else None)
    uvicorn.Server(config).run(sockets=sockets)

if __name__ == "__main__":
    main()
