#!/usr/bin/env python3

"""Packagers' declarations: for a distribution checked by name, the NVD product its packagers declare for each
of its packages. A check of that distribution's package list checks a package's declared products as primary
candidates, next to those search finds (checks._resolve).

Terms used in this module:
- distribution: an OS checked by name (one Trivy has no security data for, such as OpenWrt), as a registry
  names it: letters, digits and hyphens
- plug-in: what describes a distribution to must-fix: its entry in a registry and the program the entry
  names, which reports the product the distribution's packagers declare for each of its packages
  (plugins/openwrt/declarations.py states the contract such a program keeps)
- declaration: one such product
- run: one execution of a plug-in's program with one set of arguments
- list command: the command that prints an OS's installed packages, one per line, which the MCP server
  names to its clients, who run it on the machine being checked
- reading rule: a regular expression that matches one line of a list command's output and names its parts,
  (?P<name>...) and (?P<version>...) and, where the line gives it, (?P<source>...), the source package;
  checks.parse_package_text applies them, so no plug-in program ever reads a user's list
- data file: what the servers read about a distribution, data/cache/declared-<distribution>.json, as
  refresh writes it or as a person writes it by hand for a distribution without a plug-in

The registries, plugins.json: must-fix's own (SHIPPED_REGISTRY, in the image) and an installation's own
(LOCAL_REGISTRY, in its plug-in folder, which only the scheduler mounts, read-only), whose entries add to or
replace the shipped ones. An entry, keyed by the distribution's name:

  {"os": [<the OS names, in lower case, that a list's OS starts with when it's from this distribution>],
   "command": [<the program, as the scheduler's container runs it, and any first arguments>],
   "runs": [[<the arguments of one run, appended to the command>], ...],
   "list_command": "<the list command: one line of printable characters, at most 300>",
   "lines": [<reading rules, at most 10, in the order they're tried>],
   "merge": "add" | "prefer" | "replace"}

`os` is required, and at least one of a program (`command` with `runs`), `list_command` and `lines`. `merge` says
how a package's declared products combine with what identification and search find for it (checks._declared): add,
the default, checks them on top of everything found; prefer also lets the guesses not named like the package count
only on their exact version; replace checks the declared products alone.

A data file: {"distro", "os", "list_command", "lines", "merge", "refreshed", "runs": {<a run's arguments joined by
spaces>: {"release", "packages": {<package name, lower case>: [product IDs]}, "at", "error"?}}}; its
list_command is '' and its lines [] when the entry has none, its merge "add" when it has none, and its runs {} when
it has no program. `at` is
when a run's packages were read, and `error` why its last run failed, which kept them. A shipped plug-in's
folder also holds a baseline.json of the same form (under BASELINES), which serves until the first refresh
writes the data file.

Only the scheduler runs plug-ins (ensure, before each nightly report, and refresh); the MCP server and the API
only read the data files. A plug-in's program runs with the scheduler's own environment and access, its
tokens included, so install one only if you trust it as you trust must-fix itself. What the runner guards
against is a broken plug-in: each run is stopped after TIME_LIMIT seconds, its output is read up to
MAX_OUTPUT bytes and checked against the contract, and a run that fails keeps its previous result.

  python3 declared.py refresh                    run every plug-in now
  python3 declared.py baseline <distribution>    write a shipped plug-in's baseline.json from a refresh of it

Python 3.10+ standard library only.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import signal
import subprocess
import sys
import threading
from pathlib import Path

# Make core.py and products.py, which sit next to this file, importable however it's started.

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core  # noqa: E402
import products  # noqa: E402

# SHIPPED_REGISTRY and BASELINES are in the plugins folder next to this file (in the image, /app/plugins);
# LOCAL_REGISTRY is in the installation's plug-in folder, which the scheduler mounts at /plugins. ensure
# refreshes a data file REFRESH_SECONDS after its last refresh. A run may take TIME_LIMIT seconds and print
# MAX_OUTPUT bytes, and declare at most MAX_IDS products for a package. NAME is a distribution's name. An
# entry may hold at most MAX_RULES reading rules and a list command of at most MAX_COMMAND characters. MERGES are
# the values of an entry's merge, the first the default.
# DISPLAY_NAMES gives the name the coverage table uses for a distribution, when it isn't the name itself.

SHIPPED_REGISTRY = Path(__file__).resolve().parent / "plugins" / "plugins.json"
LOCAL_REGISTRY = Path("/plugins/plugins.json")
BASELINES = Path(__file__).resolve().parent / "plugins"
CACHE = Path(os.environ.get("DATA_DIR", "/data")) / "cache"
REFRESH_SECONDS = 7 * 86400
TIME_LIMIT = 600
MAX_OUTPUT = 64 * 1024 * 1024
MAX_IDS = 10
MAX_RULES = 10
MAX_COMMAND = 300
MERGES = ("add", "prefer", "replace")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*")
DISPLAY_NAMES = {"openwrt": "OpenWrt"}

# _memo holds each data file and baseline read, with the file's modification time, size and inode, so that
# one is read again only after it has been replaced. Two threads may both read a new file; either result is
# right.

_memo: dict = {}

def registry(log=print) -> dict:

    """The plug-ins' entries, {distribution: entry}: the shipped registry's, with the installation's over them.
    A missing registry counts as empty. A registry that isn't a JSON object, and an entry that isn't of the
    form in the module docstring, are refused and logged."""

    entries = {}
    for path in (SHIPPED_REGISTRY, LOCAL_REGISTRY):
        try:
            data = json.loads(path.read_text())
        except FileNotFoundError:
            continue
        except ValueError:
            data = None
        if not isinstance(data, dict):
            log(f"declared: {path} refused: it isn't a JSON object")
            continue

        for name, entry in data.items():
            why = _refused(name, entry)
            if why:
                log(f"declared: {path}: the entry {name!r} refused: {why}")
            else:
                entries[name] = entry
    return entries

def _refused(name: str, entry) -> str:

    """Why a registry entry isn't of the form in the module docstring, or '' when it is. Keys the form
    doesn't name are ignored."""

    strings = lambda v: isinstance(v, list) and bool(v) and all(isinstance(s, str) and s for s in v)
    if not NAME.fullmatch(name):
        return "a distribution's name has only letters, digits and hyphens"
    if not isinstance(entry, dict):
        return "it isn't a JSON object"
    if not strings(entry.get("os")) or any(o != o.lower() for o in entry["os"]):
        return "os must be a list of OS names in lower case"
    if not ({"command", "runs", "list_command", "lines"} & set(entry)):
        return "it needs a program (command and runs), a list_command or lines"

    # A program is a command with its runs.

    if "command" in entry or "runs" in entry:
        if not strings(entry.get("command")):
            return "command must be a list: the program and any first arguments"
        runs = entry.get("runs")
        if not (isinstance(runs, list) and runs and all(isinstance(r, list) and all(isinstance(a, str) for a in r)
                                                        for r in runs)):
            return "runs must be a list of argument lists"

    command = entry.get("list_command", "")
    if not (isinstance(command, str) and len(command) <= MAX_COMMAND and command.isprintable()):
        return f"list_command must be one line of printable characters, at most {MAX_COMMAND}"
    lines = entry.get("lines", [])
    if not (isinstance(lines, list) and len(lines) <= MAX_RULES):
        return f"lines must be a list of at most {MAX_RULES} reading rules"
    bad = [r for r in lines if _rule(r) is None]
    if bad:
        return f"not a regular expression naming (?P<name>...) and (?P<version>...): {str(bad[0])[:100]!r}"
    if entry.get("merge", MERGES[0]) not in MERGES:
        return f"merge must be one of {', '.join(MERGES)}"
    return ""

def _rule(pattern) -> re.Pattern | None:

    """A reading rule compiled, or None when it isn't a string, doesn't compile, or doesn't name both the
    name and the version."""

    try:
        rx = re.compile(pattern)
    except (TypeError, re.error):
        return None
    return rx if {"name", "version"} <= set(rx.groupindex) else None

def refresh(log=print) -> None:

    """Run every distribution's plug-in now and write its data file (_refresh)."""

    _refresh(registry(log), log)

def ensure(log=print) -> None:

    """Refresh the distributions in the registry whose data file is missing, or whose last refresh
    (`refreshed`) was more than REFRESH_SECONDS ago. A data file that isn't due but whose `os`,
    `list_command`, `lines` or `merge` differ from its entry's gets the entry's, written atomically, its runs
    kept and the program not run."""

    now = dt.datetime.now(dt.timezone.utc)
    due = {}
    for distro, entry in registry(log).items():
        data = _load(_data_file(distro))
        try:
            age = (now - dt.datetime.fromisoformat(data.get("refreshed"))).total_seconds()
        except (TypeError, ValueError):
            age = None
        if age is None or age > REFRESH_SECONDS:
            due[distro] = entry
        elif any(data.get(k) != v for k, v in _described(entry).items()):
            core.atomic_write(_data_file(distro), json.dumps({**data, **_described(entry)}, indent=1, sort_keys=True),
                              0o644)
            log(f"declared: {distro}: its OS names, list command, reading rules and merge written from its entry")
    _refresh(due, log)

def _described(entry: dict) -> dict:

    """What a data file copies from its registry entry: its OS names, its list command ('' without one), its
    reading rules ([] without any) and its merge ("add" without one)."""

    return {"os": entry["os"], "list_command": entry.get("list_command", ""), "lines": entry.get("lines", []),
            "merge": entry.get("merge", MERGES[0])}

def _refresh(entries: dict, log) -> None:

    """Run these distributions' plug-ins, each run in turn (_run), and write each one's data file atomically,
    readable by the servers, with what it copies from the entry (_described); a distribution without a program
    gets no runs. A good run's result replaces its previous one; a failed run keeps it, with `error` set to
    why it failed. Runs no longer in the entry are dropped. Each run is logged on one line,
    'declared: <distribution> <arguments>: release <label>, <N> packages', followed by the last line its
    program wrote on standard error, if any, or ending 'failed: <why>'."""

    for distro, entry in entries.items():
        path = _data_file(distro)
        old = _load(path).get("runs")
        old = old if isinstance(old, dict) else {}
        runs = {}
        for args in entry.get("runs", []):
            key = " ".join(args)
            result, note = _run(entry["command"] + args)
            if result:
                runs[key] = {**result, "at": core.now_iso()}
                log(f"declared: {distro} {key}: release {result['release']}, {len(result['packages'])} packages"
                    + (f"; {note}" if note else ""))
            else:
                runs[key] = {"release": "", "packages": {}, "at": "", **(old.get(key) or {}), "error": note}
                log(f"declared: {distro} {key}: failed: {note}")

        path.parent.mkdir(parents=True, exist_ok=True)
        core.atomic_write(path, json.dumps({"distro": distro, **_described(entry), "refreshed": core.now_iso(),
                                            "runs": runs}, indent=1, sort_keys=True), 0o644)

def _run(argv: list[str]) -> tuple[dict | None, str]:

    """Run a plug-in's program once: ({"release", "packages"} as _checked gives them, the last line it wrote
    on standard error) for a good run, or (None, why it failed). It runs in a process group of its own, with
    the scheduler's environment; the whole group, any program it started included, is killed once TIME_LIMIT
    seconds have passed or its output passes MAX_OUTPUT bytes. A run fails when it's killed, exits with a
    status other than 0 (why: its last line on standard error) or prints anything but the contract's object."""

    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
    except OSError as e:
        return None, f"couldn't start {argv[0]}: {e}"

    # Standard error is read in a thread of its own, keeping only its last 4 KB, so that a program writing
    # much there can't stall on a full pipe. The timer kills the process group after TIME_LIMIT seconds.

    tail, killed = bytearray(), threading.Event()

    def drain() -> None:
        while chunk := proc.stderr.read1(65536):
            tail[:] = (tail + chunk)[-4096:]

    def kill() -> None:
        killed.set()
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    reader, timer = threading.Thread(target=drain), threading.Timer(TIME_LIMIT, kill)
    reader.start()
    timer.start()
    out = proc.stdout.read(MAX_OUTPUT + 1)
    too_much = len(out) > MAX_OUTPUT
    if too_much:
        kill()

    proc.wait()
    timer.cancel()
    reader.join()
    proc.stdout.close()
    proc.stderr.close()

    last = next((line.strip() for line in reversed(bytes(tail).decode("utf-8", "replace").splitlines())
                 if line.strip()), "")[:300]
    if too_much:
        return None, f"it printed more than {MAX_OUTPUT // 1048576} MB"
    if killed.is_set():
        return None, f"stopped after {TIME_LIMIT:g} seconds"
    if proc.returncode:
        return None, last or f"exit status {proc.returncode}"
    try:
        return _checked(out), last
    except ValueError as e:
        return None, str(e)

def _checked(out: bytes) -> dict:

    """A run's output as {"release", "packages"}, with package names in lower case and each declaration cut to
    a product ID (_product_id); a package declared twice, in other cases, gets both's. ValueError, saying what's
    wrong, for output that isn't the contract's object: a release that's a string, and packages, at least one,
    each with a list of at most MAX_IDS product IDs."""

    try:
        d = json.loads(out)
    except ValueError:
        raise ValueError("its output isn't JSON") from None
    if not isinstance(d, dict) or not isinstance(d.get("release"), str):
        raise ValueError("its output has no release")
    if not isinstance(d.get("packages"), dict) or not d["packages"]:
        raise ValueError("its output declares no packages")

    packages: dict[str, list[str]] = {}
    for name, ids in d["packages"].items():
        if not (isinstance(ids, list) and len(ids) <= MAX_IDS and all(isinstance(i, str) for i in ids)):
            raise ValueError(f"package {name!r}: not a list of at most {MAX_IDS} product IDs")
        for i in ids:
            pid = _product_id(i)
            if pid is None:
                raise ValueError(f"package {name!r}: not a product ID: {i[:100]!r}")
            if pid not in packages.setdefault(name.lower(), []):
                packages[name.lower()].append(pid)
    return {"release": d["release"], "packages": packages}

def _product_id(cpe: str) -> str | None:

    """A CPE, cpe:2.3:... (its fields split on colons not escaped with a backslash) or cpe:/..., cut to the
    product ID cpe:2.3:<part>:<vendor>:<product>; None when it has no part, vendor and product."""

    if cpe.startswith("cpe:2.3:"):
        fields = re.split(r"(?<!\\):", cpe)[2:5]
    elif cpe.startswith("cpe:/"):
        fields = cpe[len("cpe:/"):].split(":")[:3]
    else:
        return None
    return "cpe:2.3:" + ":".join(fields) if len(fields) == 3 and all(fields) else None

def _data_file(distro: str) -> Path:

    """A distribution's data file."""

    return CACHE / f"declared-{distro}.json"

def _load(path: Path) -> dict:

    """A data file's or baseline's contents, {} when it's missing or isn't a JSON object (see _memo)."""

    try:
        st = path.stat()
    except OSError:
        return {}
    key = (st.st_mtime_ns, st.st_size, st.st_ino)
    if _memo.get(path, (None,))[0] != key:
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            data = {}
        _memo[path] = (key, data if isinstance(data, dict) else {})
    return _memo[path][1]

def _data(distro: str) -> dict:

    """What's known about a distribution: its data file or, while it has none, its shipped baseline; {} when
    it has neither."""

    return _load(_data_file(distro)) or _load(BASELINES / distro / "baseline.json")

def products_for(distro: str, package: str) -> dict[str, list[str]]:

    """The products a distribution's packagers declare for a package (by its name in the distribution's lists,
    in any case), as {product ID: [the releases that declared it]}, from every run of its data file or
    baseline (_data); only the IDs NVD's product index has (products.exists), so a mistyped or invented one
    adds nothing."""

    out: dict[str, list[str]] = {}
    runs = _data(distro).get("runs")
    for run in (runs.values() if isinstance(runs, dict) else []):
        ids = (run.get("packages") or {}).get(package.lower()) if isinstance(run, dict) else None
        for pid in ids if isinstance(ids, list) else []:
            if pid in out or (isinstance(pid, str) and products.exists(pid)):
                out.setdefault(pid, [])
                if run.get("release", "") not in out[pid]:
                    out[pid].append(run.get("release", ""))
    return out

def list_command(distro: str) -> str:

    """A distribution's list command, from its data file or baseline (_data); '' when it has none, or
    nothing describes the distribution."""

    command = _data(distro).get("list_command")
    return command if isinstance(command, str) else ""

def rules(distro: str) -> list[re.Pattern]:

    """A distribution's reading rules, compiled, in order, from its data file or baseline (_data); [] when it
    has none, or nothing describes the distribution. A rule that doesn't compile or doesn't name both the
    name and the version, which only a hand-written data file can hold, is left out."""

    lines = _data(distro).get("lines")
    return [rx for rx in map(_rule, lines if isinstance(lines, list) else []) if rx is not None]

def setting(distro: str) -> str:

    """How a distribution's declared products combine with what identification and search find (its merge, from
    its data file or baseline: _data): add, prefer or replace; add when it has none, when nothing describes the
    distribution, or when a hand-written data file holds another value."""

    merge = _data(distro).get("merge")
    return merge if merge in MERGES else MERGES[0]

def distro_for_os(os_text: str) -> str | None:

    """The distribution of a list from this OS: the one with an OS name (`os`, from its data file or baseline)
    that the OS text starts with, in lower case; of several, the one whose OS name is the longest. None when
    no distribution names it."""

    low = os_text.strip().lower()
    names = {p.name[len("declared-"):-len(".json")] for p in CACHE.glob("declared-*.json")}
    names |= {p.parent.name for p in BASELINES.glob("*/baseline.json")}
    found = [(len(o), d) for d in names for o in _data(d).get("os") or []
             if isinstance(o, str) and o and low.startswith(o)]
    return max(found)[1] if found else None

def write_baseline(distro: str, log=print) -> bool:

    """Refresh a shipped plug-in's distribution and write its data file as the plug-in folder's baseline.json
    (BASELINES/<distribution>/baseline.json). False, with the reason logged, when the distribution has no
    shipped plug-in folder or a run failed."""

    entries = registry(log)
    if distro not in entries or not (BASELINES / distro).is_dir():
        log(f"declared: {distro!r} has no shipped plug-in")
        return False
    _refresh({distro: entries[distro]}, log)
    data = _load(_data_file(distro))
    failed = [key for key, run in data["runs"].items() if run.get("error")]
    if failed:
        log(f"declared: no baseline written: runs failed: {', '.join(failed)}")
        return False
    core.atomic_write(BASELINES / distro / "baseline.json", json.dumps(data, indent=1, sort_keys=True) + "\n", 0o644)
    log(f"declared: {BASELINES / distro / 'baseline.json'} written")
    return True

def main() -> int:

    """The command line (see the module docstring). Exit status 2 for usage errors, 1 when no baseline was
    written."""

    a = sys.argv[1:]
    if a == ["refresh"]:
        refresh()
        return 0
    if len(a) == 2 and a[0] == "baseline":
        return 0 if write_baseline(a[1]) else 1
    print(__doc__)
    return 2

if __name__ == "__main__":
    sys.exit(main())
