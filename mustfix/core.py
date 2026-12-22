"""What several must-fix modules share: the User-Agent of outgoing requests, the current time in ISO
8601 form, atomic file writes, and version comparison.

Python 3.10+ standard library only.
"""

from __future__ import annotations

import datetime as dt
import os
import re
import tempfile
from pathlib import Path

USER_AGENT = "must-fix/1.0"

def now_iso() -> str:

    """Current UTC time in ISO 8601 form without microseconds, e.g. '2026-12-01T03:17:00+00:00'."""

    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()

def atomic_write(path: Path, data: bytes | str, mode: int = 0o640) -> None:

    """Write a file so that readers see either the old or the complete new content: the data goes to
    a temporary file in the same directory (so the rename stays on one file system), which gets the
    given mode and is then renamed over the target. The temporary file is removed if anything fails."""

    path = Path(path)
    if isinstance(data, str):
        data = data.encode()

    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise

def vkey(v: str) -> tuple:

    """Rough version ordering key (epoch, then numeric/alpha parts); good enough to pick fixes.

    Numeric parts compare as numbers and sort before alphabetic parts at the same position;
    separators are ignored."""

    m = re.match(r"^(\d+):(.*)$", v)
    epoch, rest = (int(m.group(1)), m.group(2)) if m else (0, v)
    return (epoch,) + tuple((0, int(p)) if p.isdigit() else (1, p) for p in re.findall(r"\d+|[A-Za-z]+", rest))

def vcmp(a: str, b: str) -> int:

    """Compare versions; missing trailing parts count as zero, so '0.58' == '0.58.0'.

    Returns -1, 0 or 1, using vkey's ordering. At the same position a number sorts before letters, so
    a pre-release such as '2.0rc1' sorts after '2.0'."""

    ka, kb = list(vkey(a)), list(vkey(b))
    n = max(len(ka), len(kb))
    ka += [(0, 0)] * (n - len(ka))
    kb += [(0, 0)] * (n - len(kb))
    return (ka > kb) - (ka < kb)
