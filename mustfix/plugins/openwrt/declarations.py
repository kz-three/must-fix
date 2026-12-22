#!/usr/bin/env python3

"""must-fix's plug-in for OpenWrt: the NVD product OpenWrt's packagers declare for each of its packages,
PKG_CPE_ID in the package's Makefile, read from the latest release branch of one of OpenWrt's repositories.
It is also the example to start from when writing a plug-in for another distribution.

The contract every plug-in keeps. must-fix's declared.py runs it in the scheduler, once for each run its
registry entry (plugins.json) lists, with that run's arguments after the entry's command, and:
- it prints to standard output one JSON object,
    {"release": "<what was read, e.g. 25.12>",
     "packages": {"<package name, as the distribution's package lists give it>": ["<NVD product ID>", ...]}}
  with at least one package, and at most 10 product IDs for each, each cpe:2.3:<part>:<vendor>:<product>
  (or cpe:/<part>:<vendor>:<product>; any further fields are cut off);
- it exits with status 0. Any other status, or output that isn't that object, is a failed run: must-fix keeps
  the run's previous result, and the last line on standard error is logged as the reason;
- it may write anything to standard error; the last line of a good run is logged with it;
- it fetches or reads whatever its arguments name, and must finish within declared.TIME_LIMIT seconds.

This plug-in's arguments:

  python3 declarations.py <repository or tarball> [<folder>]

  <repository or tarball>  a GitHub repository (openwrt/packages), whose latest openwrt-NN.NN branch is found
                           through GitHub's API and downloaded as a tarball; or a tarball's URL (https:// or
                           file://) or path, read as it is (for tests and mirrors)
  <folder>                 only the Makefiles under this folder of the repository count, e.g. package/ for
                           openwrt/openwrt (default: all)

A package is the name of the directory that holds its Makefile: the source package, which an `apk list` line's
{origin} ends in. Its declaration is its PKG_CPE_ID (cpe:/a:<vendor>:<product>), with $(PKG_NAME) filled in;
a Makefile without one is left out. The release is the NN.NN at the end of the tarball's top folder
(packages-openwrt-25.12). A Makefile over 1 MB is skipped, so that a damaged or tampered archive can't make
this read an enormous file into the scheduler's memory, and the number skipped is in the last line on
standard error.

Python 3.10+ standard library only.
"""

from __future__ import annotations

import json
import re
import sys
import tarfile
import urllib.request
from pathlib import Path

USER_AGENT = "must-fix/1.0"
MAX_MAKEFILE = 1024 * 1024

def get(url: str):

    """An open response for a URL, with must-fix's User-Agent."""

    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=120)

def latest_branch(repo: str) -> str:

    """The repository's latest release branch, openwrt-NN.NN with the highest NN.NN, from GitHub's list of its
    branches, read 100 to a page."""

    branches, page = [], 1
    while True:
        with get(f"https://api.github.com/repos/{repo}/branches?per_page=100&page={page}") as r:
            names = [b["name"] for b in json.load(r)]
        branches += [m.groups() for n in names if (m := re.fullmatch(r"openwrt-(\d+)\.(\d+)", n))]
        if len(names) < 100:
            break
        page += 1
    if not branches:
        raise RuntimeError(f"{repo} has no openwrt-NN.NN branch")
    major, minor = max(branches, key=lambda b: (int(b[0]), int(b[1])))
    return f"openwrt-{major}.{minor}"

def product_id(cpe: str) -> str | None:

    """A PKG_CPE_ID as cpe:2.3:<part>:<vendor>:<product>, or None when it isn't a CPE with all three."""

    if cpe.startswith("cpe:2.3:"):
        fields = cpe.split(":")[2:5]
    elif cpe.startswith("cpe:/"):
        fields = cpe[len("cpe:/"):].split(":")[:3]
    else:
        return None
    return "cpe:2.3:" + ":".join(fields) if len(fields) == 3 and all(fields) else None

def declarations(tarball, folder: str) -> tuple[str, dict[str, list[str]], int, int]:

    """(release, {package: [product IDs]}, Makefiles read, Makefiles skipped as over MAX_MAKEFILE) from a
    gzipped tarball given as an open file, read as it streams. Only the Makefiles under `folder`, inside the
    tarball's top folder, count."""

    release, packages, read, skipped = None, {}, 0, 0
    with tarfile.open(fileobj=tarball, mode="r|gz") as tf:
        for m in tf:
            top, _, path = m.name.partition("/")
            if release is None:
                found = re.search(r"(\d+\.\d+)$", top)
                if not found:
                    raise RuntimeError(f"can't tell the release from the tarball's top folder {top!r}")
                release = found.group(1)

            if not m.isfile() or not path.startswith(folder) or not path.endswith("/Makefile"):
                continue
            if m.size > MAX_MAKEFILE:
                skipped += 1
                continue

            # The last assignment of each variable counts, as in make; $(PKG_NAME) in PKG_CPE_ID is the
            # package's PKG_NAME.

            read += 1
            text = tf.extractfile(m).read().decode("utf-8", "replace")
            var = dict(re.findall(r"(?m)^(PKG_NAME|PKG_CPE_ID)\s*[:?]?=\s*(.*?)\s*$", text))
            pid = product_id(var.get("PKG_CPE_ID", "").replace("$(PKG_NAME)", var.get("PKG_NAME", "$(PKG_NAME)")))
            if pid:
                ids = packages.setdefault(path[:-len("/Makefile")].rsplit("/", 1)[-1], [])
                if pid not in ids:
                    ids.append(pid)
    if release is None:
        raise RuntimeError("the tarball is empty")
    return release, packages, read, skipped

def main() -> None:

    """Read the declarations the arguments name (see the module docstring) and print them."""

    if not 2 <= len(sys.argv) <= 3:
        sys.exit("usage: declarations.py <repository or tarball> [<folder>]")
    source, folder = sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else ""

    if "://" in source:
        what, tarball = source, get(source)
    elif Path(source).is_file():
        what, tarball = source, open(source, "rb")
    elif re.fullmatch(r"[\w.-]+/[\w.-]+", source):
        branch = latest_branch(source)
        what, tarball = f"{source} {branch}", get(f"https://codeload.github.com/{source}/tar.gz/refs/heads/{branch}")
    else:
        sys.exit(f"not a GitHub repository, a URL or a file: {source!r}")

    with tarball:
        release, packages, read, skipped = declarations(tarball, folder)
    print(json.dumps({"release": release, "packages": packages}))
    print(f"{what}: {read} Makefiles read, {len(packages)} packages with a declaration, {skipped} over 1 MB skipped",
          file=sys.stderr)

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        sys.exit(f"{type(e).__name__}: {e}")
