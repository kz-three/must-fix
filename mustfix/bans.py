#!/usr/bin/env python3

"""Bans for the MCP server: an address that keeps failing to get in is cut off before TLS, and so is
one that already holds too many connections. Also the server's listening sockets, which do both, and the
record of bans.

After BAN_AFTER_FAILURES refused requests (auth.deny's bare 401s, and connections slowclients closed
for sending a request's headers or body too slowly; default 10, 0 turns bans off) from an address
within an hour, its new connections are reset as soon as they're accepted, before any TLS or HTTP, for
BAN_HOURS (default 24). A request with a valid token resets an address's count. An address may also
hold at most CONNECTIONS_PER_ADDRESS connections at once, counted by connections.admit; a new one
beyond that is reset the same way. Addresses are counted, and banned, as connections.key gives them:
an IPv6 address with its whole /64, since one machine can use many addresses in it, and never the
machine itself (127.0.0.0/8, ::1), where health checks come from, or the default gateway, from which
Docker relays outside connections in some set-ups.

Bans are kept in memory and recorded in HISTORY (data/bans/history.jsonl), one JSON line per ban: when, the
address, how long, until when, and the reasons for the failures that led to it. At start, the MCP server
reloads the bans still in force (restore), so a restart doesn't lift them, unless bans are off. The record is
only appended to, and kept: bans are rare.

  python3 bans.py history    the bans recorded, newest first, each in force (until when) or expired

Python 3.10+ standard library only.
"""

from __future__ import annotations

import collections
import datetime as dt
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

# Make connections.py, which sits next to this file, importable however it's started.

sys.path.insert(0, str(Path(__file__).resolve().parent))
import connections  # noqa: E402

AFTER = int(os.environ.get("BAN_AFTER_FAILURES") or 10)
HOURS = float(os.environ.get("BAN_HOURS") or 24)
WINDOW = 3600
HISTORY = Path(os.environ.get("DATA_DIR", "/data")) / "bans" / "history.jsonl"

# _failures holds, per address (an IPv6 address as its /64), the times of its failures in the last
# WINDOW seconds, each with its reason; _bans, per banned address, when its ban ends. Both are ordered oldest first (an
# address moves to the end at each failure, and all bans last as long), so expired entries are
# dropped from the front, and beyond MAX_ADDRESSES the oldest go too: a flood of addresses can't fill
# memory. _lock guards both.

MAX_ADDRESSES = 10000
_failures: collections.OrderedDict[str, list[tuple[float, str]]] = collections.OrderedDict()
_bans: collections.OrderedDict[str, float] = collections.OrderedDict()
_lock = threading.Lock()
_history_lock = threading.Lock()

def log(msg: str) -> None:

    """Print a timestamped line to stdout, the container log (docker logs must-fix-mcp), in the same
    form as mcp_server.log."""

    print(time.strftime("%Y-%m-%d %H:%M:%S ") + msg, flush=True)

def _expire(table: collections.OrderedDict, alive) -> None:

    """Drop the entries at the front of a table that alive(value) says are over, then the oldest
    beyond MAX_ADDRESSES."""

    while table and not alive(next(iter(table.values()))):
        table.popitem(last=False)
    while len(table) > MAX_ADDRESSES:
        table.popitem(last=False)

def failure(address: str, reason: str = "") -> None:

    """Count a refused request from this address, and why it was refused (auth.deny's reason, or a slow
    request's); the one that makes BAN_AFTER_FAILURES within WINDOW bans it, logged as 'banned <address> for
    <hours> hours after <n> failed attempts' and recorded (_record)."""

    key = connections.key(address) if AFTER > 0 else None
    if key is None:
        return
    now = time.time()
    with _lock:
        recent = [(t, r) for t, r in _failures.pop(key, []) if t > now - WINDOW] + [(now, reason)]
        if len(recent) < AFTER:
            _failures[key] = recent
            _expire(_failures, lambda f: f[-1][0] > now - WINDOW)
            return
        _bans.pop(key, None)
        _bans[key] = now + HOURS * 3600
        _expire(_bans, lambda until: until > now)
    log(f"banned {key} for {HOURS:g} hours after {len(recent)} failed attempts")
    _record(key, now, [r for _, r in recent])

def _iso(t: float) -> str:

    """A Unix time as UTC ISO 8601 without fractions of a second."""

    return dt.datetime.fromtimestamp(t, dt.timezone.utc).replace(microsecond=0).isoformat()

def _record(key: str, now: float, reasons: list[str]) -> None:

    """Append a ban to HISTORY, readable only by its owner and group; a failure to write it is a warning in
    the log, and the ban stands. Only this process writes the file; the lock keeps its threads' lines whole."""

    line = {"at": _iso(now), "address": key, "hours": HOURS, "until": _iso(now + HOURS * 3600),
            "failures": len(reasons), "reasons": dict(collections.Counter(r or "unknown" for r in reasons))}
    try:
        HISTORY.parent.mkdir(parents=True, exist_ok=True)
        with _history_lock:
            fd = os.open(HISTORY, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
            with os.fdopen(fd, "a") as f:
                f.write(json.dumps(line) + "\n")
    except OSError as e:
        log(f"warning: couldn't record the ban of {key} in {HISTORY}: {e}")

def _history() -> list[dict]:

    """The bans in HISTORY, in the order they were recorded; a line that isn't a ban as _record writes it is
    left out. [] without the file."""

    try:
        text = HISTORY.read_text()
    except FileNotFoundError:
        return []
    out = []
    for line in text.splitlines():
        try:
            b = json.loads(line)
            dt.datetime.fromisoformat(b["until"])
            dt.datetime.fromisoformat(b["at"])
            str(b["address"])
        except (ValueError, TypeError, KeyError):
            continue
        out.append(b)
    return out

def restore() -> int:

    """Reload the recorded bans still in force (_history), as the MCP server does at start; none when bans are
    off (BAN_AFTER_FAILURES 0). Returns how many addresses are banned after it."""

    if AFTER <= 0:
        return 0
    now = time.time()
    with _lock:
        for b in _history():
            until = dt.datetime.fromisoformat(b["until"]).timestamp()
            if until > now:
                _bans.pop(b["address"], None)
                _bans[b["address"]] = until
        _expire(_bans, lambda until: until > now)
        return len(_bans)

def success(address: str) -> None:

    """A request from this address had a valid token: its count of failures starts again."""

    key = connections.key(address)
    if key is not None:
        with _lock:
            _failures.pop(key, None)

def banned(address: str) -> bool:

    """Whether this address is banned now."""

    key = connections.key(address)
    with _lock:
        return key is not None and _bans.get(key, 0) > time.time()

class _Counted(socket.socket):

    """An accepted connection that counts towards its address's connections.MAX_OPEN: closing it
    releases its place. The event loop's transport closes it when the connection ends, however it ends;
    a second close() doesn't release the place again."""

    key = None

    def close(self):
        if self.key is not None:
            connections.release(self.key)
            self.key = None
        super().close()

class _Listener(socket.socket):

    """A listening socket whose accept() resets a connection at once (connections.reset), before the
    server reads anything from it, when its address is banned or already holds connections.MAX_OPEN
    connections, and accepts the next one. Any other connection is returned as a _Counted socket, so
    that its place is released when it closes, except one from the machine itself or the default
    gateway, which are neither banned nor limited. When no other connection is waiting, accept() raises
    BlockingIOError, as any non-blocking accept does, and the event loop waits for the next."""

    def accept(self):
        while True:
            conn, addr = super().accept()
            key = connections.key(addr[0])
            if key is None:
                return conn, addr
            if not banned(addr[0]) and connections.admit(key):
                counted = _Counted(fileno=conn.detach())
                counted.key = key
                return counted, addr
            connections.reset(conn)

def listeners(port: int) -> list[socket.socket]:

    """The MCP server's listening sockets on this port, bound as uvicorn binds its own (with
    SO_REUSEADDR): one on every IPv4 address and, where the machine has IPv6, one on every IPv6
    address. The IPv6 one takes only IPv6 (IPV6_V6ONLY); otherwise it would also take IPv4, presenting
    each IPv4 address as ::ffff:a.b.c.d, which bans would count, by its /64, as one address for every
    IPv4 client. The server listens on both."""

    socks = [_Listener(socket.AF_INET, socket.SOCK_STREAM)]
    socks[0].setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    socks[0].bind(("0.0.0.0", port))

    # On a machine whose kernel has no IPv6, creating the IPv6 socket fails, and the server listens on
    # IPv4 only. Where IPv6 is only switched off on the network, as in a Docker network without IPv6,
    # the socket is still bound, and simply never gets a connection.

    try:
        sock = _Listener(socket.AF_INET6, socket.SOCK_STREAM)
    except OSError:
        return socks
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind(("::", port))
    return socks + [sock]

def main() -> int:

    """The command line (see the module docstring): the bans recorded, newest first (of two made in the same
    second, the one recorded later first), each with when it was made, the address, how long, whether it's
    in force (and until when) or expired, and its failures' reasons. Exit status 2 for usage errors."""

    if sys.argv[1:] != ["history"]:
        print(__doc__)
        return 2
    rows = _history()
    if not rows:
        print(f"No bans recorded in {HISTORY}.")
    now = time.time()
    for b in sorted(reversed(rows), key=lambda b: b["at"], reverse=True):
        until = dt.datetime.fromisoformat(b["until"])
        state = f"in force until {b['until'][:16].replace('T', ' ')} UTC" if until.timestamp() > now else "expired"
        reasons = ", ".join(f"{n} {r}" for r, n in (b.get("reasons") or {}).items())
        print(f"{b['at'][:16].replace('T', ' ')} UTC  {b['address']}  {b.get('hours', 0):g} hours, {state}; "
              f"{b.get('failures', '?')} failures: {reasons}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
