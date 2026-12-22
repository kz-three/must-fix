"""The MCP server's limit on each user's checks: at most RATE_LIMIT a minute (30 by default; 0 turns
the limit off), counted in memory over the last 60 seconds, so a restart starts every count afresh.

Python 3.10+ standard library only.
"""

from __future__ import annotations

import collections
import os
import threading
import time

# LIMIT: the checks a user may run in any WINDOW seconds. _checks holds, per user, the times of the
# checks counted in the last WINDOW seconds, at most LIMIT each; users are known (they had a valid
# token), so it can't grow beyond them. _lock guards it.

LIMIT = int(os.environ.get("RATE_LIMIT") or 30)
WINDOW = 60
_checks: dict[str, collections.deque] = {}
_lock = threading.Lock()

def allow(user: str) -> bool:

    """Whether this user may run another check now; if so, it's counted. A refused check isn't
    counted, so a user is served again as soon as their oldest counted check is a minute old."""

    if LIMIT <= 0:
        return True
    now = time.monotonic()
    with _lock:
        times = _checks.setdefault(user, collections.deque())
        while times and times[0] <= now - WINDOW:
            times.popleft()
        if len(times) >= LIMIT:
            return False
        times.append(now)
        return True
