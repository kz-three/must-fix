#!/usr/bin/env python3

"""Runs the must-fix job every day at SCHEDULE_TIME (HH:MM in the container's TZ): first, once a week,
the plug-ins that report the products packagers declare (declared.py), then the report, then, if a
Claude credential is configured, has Claude Code write the action plan into the report and checks the
plan against the report, and, if MAIL_TO is set, emails the report (mailer.py).

  python3 /app/scheduler.py          # scheduler loop (the container's main process)
  python3 /app/scheduler.py --now    # run the job once, immediately, and email its report
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

# Make core.py, declared.py, mailer.py and products.py, which sit next to this file, importable however
# it's started.

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core  # noqa: E402
import declared  # noqa: E402
import mailer  # noqa: E402
import products  # noqa: E402

# APP is this script's directory (/app in the image): must_fix.py is there, and so is the must-fix
# skill (.claude/skills/must-fix/SKILL.md) that Claude Code runs as /must-fix.
#
# CLAUDE_TOOLS is all that the headless Claude Code run may use: must_fix.py with any arguments,
# name_map.py only to search NVD's products, and reading and editing report files ('//' starts an
# absolute path). It may not change the name map: a mapping changes every later check of its name, so
# the run proposes mappings in the action plan, and an admin saves them. Anything else is denied
# without a prompt, including a compound command (&&, ;, pipes or redirection) unless every part of
# it is allowed. A script the skill should use must be allowed both here and in the skill's
# allowed-tools.

APP = Path(__file__).resolve().parent
CLAUDE_TOOLS = ["Bash(python3 /app/must_fix.py *)", "Bash(python3 /app/name_map.py search *)", "Read(//data/reports/**)",
                "Edit(//data/reports/**)"]

# What check_plan looks for in an action plan. CVE IDs. Versions: numbers with at least one dot, with
# anything a package version may hold after them (1.2.4-1+deb12u1, 149.0.2~build1), and not part of a
# longer word (libssl1.1); a number directly followed by '%' is a percentage, such as an EPSS score below
# 1% (0.043%), which the must-fix skill has Claude write as the report does, and not a version. Host
# headings: '### <host>', with anything after the name ('### web01 (debian 12)'); the report of a running
# container's image is the host 'image <reference>', whose name has a space ('### image debian:12').
# Product IDs: cpe:2.3:<a|o|h>:<vendor>:<product>, the products the skill proposes for a name search
# couldn't place, whose fields may hold backslash escapes; the '2.3' in one is the CPE format's version,
# not a version of the software.

CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
VERSION = re.compile(r"(?<![\w.])\d+(?:\.\d+)+[\w.~+:-]*")
HOST_HEADING = re.compile(r"^### (image \S+|[A-Za-z0-9][A-Za-z0-9._-]*)", re.M)
PRODUCT_ID = re.compile(r"cpe:2\.3:[aho](?::(?:\\.|[A-Za-z0-9_.-])+){2}")

def log(msg: str) -> None:

    """Print a timestamped line to stdout, the container log (docker logs must-fix-scheduler)."""

    print(time.strftime("%Y-%m-%d %H:%M:%S ") + msg, flush=True)

def claude_env() -> dict | None:

    """Environment for Claude Code, or None when the action plan is disabled.

    docker-compose.yml always passes both credential variables, possibly empty; empty ones are
    removed so Claude Code only sees a credential that is set. CLAUDE_PLAN off (or false, no, 0)
    disables the step; on (or true, yes, 1) also logs a line when no credential is set; anything else,
    such as the default auto, uses Claude whenever a credential is set. Claude Code's HOME directory is
    created first, since the container's root file system is read-only and HOME is on /tmp."""

    mode = os.environ.get("CLAUDE_PLAN", "auto").strip().lower()
    env = {k: v for k, v in os.environ.items()
           if not (k in ("CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY") and not v.strip())}
    has_credential = "CLAUDE_CODE_OAUTH_TOKEN" in env or "ANTHROPIC_API_KEY" in env

    if mode in ("off", "false", "no", "0"):
        return None
    if not has_credential:
        if mode in ("on", "true", "yes", "1"):
            log("CLAUDE_PLAN is on but neither CLAUDE_CODE_OAUTH_TOKEN nor ANTHROPIC_API_KEY is set")
        return None

    Path(env.get("HOME", "/tmp/home")).mkdir(parents=True, exist_ok=True)
    return env

def run_job() -> int:

    """Refresh the packagers' declarations when they're a week old (declared.ensure), run must_fix.py,
    then, if configured, Claude Code with the must-fix skill, which replaces the report's
    <!-- ACTION-PLAN --> line with an action plan, proposing in it the NVD products of software names
    that search couldn't place, for an admin to save; check_plan then checks the plan against the
    report. Returns must_fix.py's exit status when it failed, 0 when the plan was written, whatever the
    check found, or isn't configured, and 1 when Claude didn't write it in two attempts."""

    log("must-fix run starting")

    # The declarations' refresh never fails the run: an error is logged, and checks go on with the
    # declarations the data files already hold.

    try:
        declared.ensure(log)
    except Exception as e:
        log(f"warning: couldn't refresh the packagers' declarations: {e}")

    r = subprocess.run([sys.executable, str(APP / "must_fix.py")], cwd=APP)
    if r.returncode != 0:
        log(f"report failed (exit code {r.returncode}); skipping the Claude step")
        return r.returncode

    env = claude_env()
    if env is None:
        log("report written; Claude action plan not configured")
        return 0

    # Claude Code runs in /app, where it finds the skill, with at most 20 minutes per attempt, on the
    # model CLAUDE_MODEL names (opus by default; any name or alias Claude Code's --model accepts, for a
    # plan without Opus e.g. sonnet). --permission-prompts none denies anything outside CLAUDE_TOOLS
    # instead of asking.

    latest = Path(os.environ.get("DATA_DIR", "/data")) / "reports" / "latest.md"
    model = os.environ.get("CLAUDE_MODEL", "").strip() or "opus"
    for attempt in (1, 2):
        log("asking Claude for the action plan" + (" (retry)" if attempt == 2 else ""))
        try:
            subprocess.run(["claude", "-p", "/must-fix", "--model", model, "--allowedTools", *CLAUDE_TOOLS,
                            "--permission-prompts", "none"], cwd=APP, env=env, timeout=1200)
        except subprocess.TimeoutExpired:
            log("Claude step timed out")

        # Claude can exit 0 without having edited the report, so check the file itself. A plan that
        # was written is then checked against the report, and kept whatever the check finds.

        if "<!-- ACTION-PLAN -->" not in latest.read_text():
            log("action plan written")
            check_plan(latest.parent)
            return 0

    log("WARNING: Claude did not write the action plan; the report is complete without it")
    return 1

def not_in_report(plan: str, report: str) -> list[str]:

    """The CVE IDs, versions and host headings (see CVE_ID, VERSION and HOST_HEADING) in an action
    plan that its report doesn't have, in that order and each once; `report` is the report's JSON
    text. A CVE ID must be one of the report's, and a host heading must name one of its hosts. A
    version must appear in the report on its own or at the start of a longer version (6.8 in
    6.8.0-149, 0.58 in 0.58.0), not within a longer number (2.0.3 isn't in 2.0.34). Trailing
    punctuation, such as a full stop ending a sentence, isn't part of a version. The plan's product IDs
    (PRODUCT_ID) are left out before versions are read: the report doesn't name a product the plan
    proposes, since the entry wasn't checked as that product, so not_in_nvd checks them instead."""

    ids = set(CVE_ID.findall(report))
    hosts = {h["host"] for h in json.loads(report)["hosts"]}
    gaps = [c for c in CVE_ID.findall(plan) if c not in ids]
    text = PRODUCT_ID.sub(" ", plan)
    for m in VERSION.finditer(text):
        v = m.group(0).rstrip(".:-~+")
        if text[m.end():m.end() + 1] != "%" and not re.search(rf"(?<![\w.]){re.escape(v)}(?!\d)", report):
            gaps.append(v)
    gaps += [h for h in HOST_HEADING.findall(plan) if h not in hosts]
    return list(dict.fromkeys(gaps))

def not_in_nvd(plan: str) -> list[str]:

    """The product IDs (PRODUCT_ID) in an action plan that NVD's product index doesn't have
    (products.exists, as name_map.set_mapping checks one before saving it), in the plan's order and
    each once. A full stop ending a sentence isn't part of an ID."""

    named = dict.fromkeys(m.group(0).rstrip(".") for m in PRODUCT_ID.finditer(plan))
    return [p for p in named if not products.exists(p)]

def check_plan(reports: Path) -> None:

    """Check the action plan in latest.md and in the dated report (latest.json's files.md) against the
    report, latest.json (not_in_report), and the product IDs it proposes against NVD's product index
    (not_in_nvd), and write each plan's first line under its heading, in place of any line Claude wrote
    there: when, and that the plan was checked, or what the report doesn't have and then the proposed
    products NVD doesn't have (the first ten of each, then how many more). The plan is kept either way.
    Each file's result is logged, gaps and unknown products each as a warning naming them all; a file
    without an '## Action plan' section is left as it is, with a warning. Each file is replaced
    atomically, so the MCP server never reads a partly written report."""

    report = (reports / "latest.json").read_text()
    when = time.strftime("%Y-%m-%d %H:%M", time.gmtime())
    for path in (reports / "latest.md", Path(json.loads(report)["files"]["md"])):
        md = path.read_text()
        plan = re.search(r"^## Action plan\n.*?(?=^## )", md, re.M | re.S)
        if not plan:
            log(f"WARNING: no '## Action plan' section in {path.name}; not checked")
            continue

        gaps, unknown = not_in_report(plan.group(0), report), not_in_nvd(plan.group(0))
        if gaps:
            log(f"WARNING: action plan in {path.name} names what the report doesn't have: {', '.join(gaps)}")
        if unknown:
            log(f"WARNING: action plan in {path.name} proposes products NVD doesn't have: {', '.join(unknown)}")
        if not gaps and not unknown:
            log(f"action plan in {path.name}: every CVE, version and host it names is in the report")

        result = "; ".join(f"{what}: " + ", ".join(found[:10]) + (f" +{len(found) - 10} more" if len(found) > 10 else "")
                           for what, found in (("not in the report", gaps), ("not in NVD", unknown)) if found)
        result = result or "checked against the report"

        # The line goes right under the heading, replacing a 'Written by Claude' line Claude may have
        # written itself, so a plan never has two.

        md = re.sub(r"^## Action plan\n+(?:_Written by Claude[^\n]*\n+)?",
                    lambda _: f"## Action plan\n\n_Written by Claude, {when} UTC; {result}._\n\n", md, count=1, flags=re.M)
        core.atomic_write(path, md)

def nightly() -> int:

    """One run of the job (run_job), then the email of its report (mailer.send_report), which also
    reports a run that wrote none. Returns run_job's exit status."""

    started = time.time()
    status = run_job()
    mailer.send_report(started, status)
    return status

def next_run(now: dt.datetime, hh: int, mm: int) -> dt.datetime:

    """The next hh:mm after `now`: today if it's still ahead, otherwise tomorrow (local time)."""

    t = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    return t if t > now else t + dt.timedelta(days=1)

def main() -> None:

    """--now: one run (nightly: the job and its email), exiting with its status. Otherwise run once
    at start if RUN_ON_START is set, then every day at SCHEDULE_TIME. The wait is slept in steps of at most five minutes, recomputing
    what's left each time, so it follows changes to the system clock."""

    if "--now" in sys.argv:
        sys.exit(nightly())

    when = os.environ.get("SCHEDULE_TIME", "03:17").strip()
    m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", when)
    if not m:
        sys.exit(f"SCHEDULE_TIME must be HH:MM (24-hour), got {when!r}")
    hh, mm = int(m.group(1)), int(m.group(2))

    if os.environ.get("RUN_ON_START", "").strip().lower() in ("1", "true", "yes", "on"):
        nightly()
    while True:
        nxt = next_run(dt.datetime.now(), hh, mm)
        log(f"next run at {nxt:%Y-%m-%d %H:%M} ({os.environ.get('TZ', 'UTC')})")
        while (remaining := (nxt - dt.datetime.now()).total_seconds()) > 0:
            time.sleep(min(remaining, 300))
        nightly()

if __name__ == "__main__":
    main()
