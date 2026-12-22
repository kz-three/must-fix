"""Emailing the nightly report: after each run (scheduler.py), the action plan and the summary go to
MAIL_TO, with the full report attached; after a run that wrote no report, an email saying it failed.
So an email arrives every night, and a missing one means the scheduler itself isn't running. Without
MAIL_TO, nothing is sent.

The email goes through SMTP_HOST (an account's server: SMTP_USER and SMTP_PASSWORD, sender MAIL_FROM,
by default SMTP_USER) over TLS only, because a report lists its machines' weaknesses: on SMTP_PORT 465
TLS from the start, on any other (default 587) STARTTLS, which must be offered. The server's
certificate is verified against the system's trusted authorities. A failure to send is a warning in
the scheduler's log and never fails the run. MAIL_FORMAT html adds an HTML version of the body, which
_html converts from the report's Markdown.

Python 3.10+ standard library only.
"""

from __future__ import annotations

import email.utils
import html
import json
import os
import re
import smtplib
import ssl
import time
from email.message import EmailMessage
from pathlib import Path

def log(msg: str) -> None:

    """Print a timestamped line to stdout, the container log (docker logs must-fix-scheduler), in the
    same form as scheduler.log."""

    print(time.strftime("%Y-%m-%d %H:%M:%S ") + msg, flush=True)

def send_report(started: float, status: int) -> None:

    """Email the report of the run that started at `started` (a Unix time), whose job ended with exit
    status `status` (scheduler.run_job's): its action plan and summary, with the full report attached,
    or, when it wrote no report (latest.json is older than the run), that it failed. The settings are
    read from the environment at each call."""

    to = [a.strip() for a in os.environ.get("MAIL_TO", "").split(",") if a.strip()]
    if not to:
        return
    host, user = os.environ.get("SMTP_HOST", "").strip(), os.environ.get("SMTP_USER", "").strip()
    sender = os.environ.get("MAIL_FROM", "").strip() or user
    if not host or not sender:
        log("warning: MAIL_TO is set, but SMTP_HOST or a sender (MAIL_FROM or SMTP_USER) isn't; the report wasn't emailed")
        return

    msg = EmailMessage()
    msg["From"], msg["To"] = sender, ", ".join(to)
    msg["Date"], msg["Message-ID"] = email.utils.formatdate(), email.utils.make_msgid(domain=sender.rpartition("@")[2] or None)
    reports = Path(os.environ.get("DATA_DIR", "/data")) / "reports"
    latest = reports / "latest.json"
    day = time.strftime("%Y-%m-%d", time.gmtime(started))

    # The run wrote no report: say so, with the job's exit status.

    if not latest.exists() or latest.stat().st_mtime < started:
        msg["Subject"] = f"must-fix {day}: the nightly run failed"
        msg.set_content(f"The nightly run that started at {time.strftime('%H:%M', time.gmtime(started))} UTC wrote no "
                        f"report (exit status {status}). See docker logs must-fix-scheduler.\n")
        _send(msg, host, user, sender, to)
        return

    # The subject gives the updates to install on all hosts, the exploited CVEs new since the previous
    # run, and any errors. The body is the report's action plan and its summary (the table, with any
    # error lines), which end where the first host's section starts; without a plan (Claude isn't
    # configured, or didn't write one), the summary alone.

    report, md = json.loads(latest.read_text()), (reports / "latest.md").read_text()
    updates = sum(h["counts"]["must_fix_actions"] for h in report["hosts"])
    new = sum(c.get("new", 0) for c in (report.get("changes") or {}).values())
    errors = len(report.get("errors") or [])
    msg["Subject"] = (f"must-fix {day}: {updates} update{'' if updates == 1 else 's'} to install, {new} new exploited "
                      f"CVE{'' if new == 1 else 's'}" + (f", {errors} error{'' if errors == 1 else 's'}" if errors else ""))
    plan = re.search(r"^## Action plan\n.*?(?=^## )", md, re.M | re.S)
    summary = re.search(r"^## Summary\n.*?(?=^## |\Z)", md, re.M | re.S)
    name = Path(report["files"]["md"]).name
    body = (f"must-fix's nightly report of {report['generated_at'][:16].replace('T', ' ')} UTC. The full report is "
            f"attached ({name}).\n\n" + (plan.group(0) if plan else "No action plan this time.\n\n")
            + (summary.group(0) if summary else ""))
    msg.set_content(body)
    if os.environ.get("MAIL_FORMAT", "").strip().lower() == "html":
        msg.add_alternative(_html(body), subtype="html")
    msg.add_attachment(md, subtype="markdown", filename=name)
    _send(msg, host, user, sender, to)

def _send(msg: EmailMessage, host: str, user: str, sender: str, to: list[str]) -> None:

    """Send the message over TLS (see the module docstring), logging in when SMTP_USER is set, and log
    the outcome. A server that doesn't offer STARTTLS, a certificate that doesn't verify or any other
    error means the message isn't sent, logged as a warning; the password is never logged."""

    port = int(os.environ.get("SMTP_PORT") or 587)
    ctx = ssl.create_default_context()
    try:
        with (smtplib.SMTP_SSL(host, port, context=ctx, timeout=60) if port == 465
              else smtplib.SMTP(host, port, timeout=60)) as smtp:
            if port != 465:
                smtp.starttls(context=ctx)
            if user:
                smtp.login(user, os.environ.get("SMTP_PASSWORD", ""))
            smtp.send_message(msg, from_addr=sender, to_addrs=to)
    except (OSError, smtplib.SMTPException) as e:
        log(f"warning: couldn't email the report through {host}:{port}: {e}")
        return
    log(f"report emailed to {', '.join(to)}")

def _inline(text: str) -> str:

    """A line's text as HTML: escaped, with Markdown's `code`, **bold** and _italics_."""

    text = html.escape(text, quote=False)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    return re.sub(r"(?<![\w/])_(?=\S)(.+?)(?<=\S)_(?!\w)", r"<em>\1</em>", text)

def _html(md: str) -> str:

    """The email's body as an HTML document, converted from the Markdown the report and Claude's plan
    use: headings, tables (the first row as the header; '\\|' is a '|' within a cell), numbered and
    bulleted lists, quotes and paragraphs, one per line, with _inline's formatting. Anything else stays
    as escaped text."""

    blocks, table, items, kind = [], [], [], ""

    def flush() -> None:
        nonlocal table, items
        if table:
            blocks.append('<table border="1" cellspacing="0" cellpadding="4">'
                          + "".join("<tr>" + "".join(f"<{t}>{c}</{t}>" for c in row) + "</tr>"
                                    for t, row in zip(["th"] + ["td"] * (len(table) - 1), table)) + "</table>")
        if items:
            blocks.append(f"<{kind}>" + "".join(f"<li>{i}</li>" for i in items) + f"</{kind}>")
        table, items = [], []

    for line in md.splitlines():
        s = line.strip()
        if s.startswith("|"):
            if items:
                flush()
            if not set(s) <= set("|-: "):
                table.append([_inline(c.strip().replace("\\|", "|")) for c in re.split(r"(?<!\\)\|", s.strip("|"))])
            continue
        m = re.match(r"(\d+\.|-) (.*)", s)
        if m:
            listed = "ol" if m.group(1)[0].isdigit() else "ul"
            if table or (items and kind != listed):
                flush()
            kind = listed
            items.append(_inline(m.group(2)))
            continue
        flush()
        h = re.match(r"(#{1,6}) (.*)", s)
        if h:
            blocks.append(f"<h{len(h.group(1))}>{_inline(h.group(2))}</h{len(h.group(1))}>")
        elif s.startswith(">"):
            blocks.append(f"<blockquote>{_inline(s.lstrip('> '))}</blockquote>")
        elif s:
            blocks.append(f"<p>{_inline(s)}</p>")
    flush()
    return "<html><body>\n" + "\n".join(blocks) + "\n</body></html>\n"
