"""What must-fix's two servers share about their clients' connections: how an address is counted, the
limit on the connections an address may hold open at once, the reset of a connection refused for it,
and the settings of the time limits on a connection's TLS handshake, request headers and request body.
Each server applies them its own way: the MCP server through bans.py's listening sockets and
slowclients.py, the API in api.py.

An address may hold at most CONNECTIONS_PER_ADDRESS (MAX_OPEN; default 20, 0 for no limit)
connections at once; a server resets a new one beyond that as it accepts it, before any TLS or HTTP
(reset). An IPv6 address counts with its whole /64, since one machine can use many addresses in it.
The machine itself (127.0.0.0/8, ::1), where health checks come from, and the default gateway, from
which Docker relays outside connections in some set-ups, are never limited (key). The counts live in
memory, so a restart starts them afresh.

The time limits, in seconds, come from the environment and must be more than 0, or the server doesn't
start: TLS_HANDSHAKE_SECONDS (default 10) for the TLS handshake, HEADER_SECONDS (default 10) for a
request's headers and BODY_SECONDS (default 60) for its body after the headers.

Python 3.10+ standard library only.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
import threading
import time
from pathlib import Path

def _seconds(name: str, default: float) -> float:

    """A time limit from the environment, `default` when unset or empty; more than 0, or the server
    doesn't start."""

    seconds = float(os.environ.get(name) or default)
    if seconds <= 0:
        raise ValueError(f"{name} must be more than 0, got {seconds:g}")
    return seconds

HEADER_SECONDS = _seconds("HEADER_SECONDS", 10)
BODY_SECONDS = _seconds("BODY_SECONDS", 60)
TLS_HANDSHAKE_SECONDS = _seconds("TLS_HANDSHAKE_SECONDS", 10)

# _open holds, per address (as key gives it), how many of its connections are open; an address leaves
# it when its last one closes, so it holds no more entries than there are open connections. _full
# holds the addresses that have had a connection reset for being at MAX_OPEN since one of their
# connections last closed, so that each time an address reaches the limit is logged once. _lock
# guards both.

MAX_OPEN = int(os.environ.get("CONNECTIONS_PER_ADDRESS") or 20)
_open: dict[str, int] = {}
_full: set[str] = set()
_lock = threading.Lock()

def log(msg: str) -> None:

    """Print a timestamped line to stdout, the container log of whichever server uses this module
    (docker logs must-fix-mcp or must-fix-api), in the same form as the servers' own log lines."""

    print(time.strftime("%Y-%m-%d %H:%M:%S ") + msg, flush=True)

def _gateway() -> str | None:

    """The default gateway's IPv4 address, from the kernel's routing table (its address is written in
    hexadecimal, in the machine's byte order), or None without one."""

    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            f = line.split()
            if f[1] == "00000000":
                return socket.inet_ntoa(struct.pack("=L", int(f[2], 16)))
    except OSError:
        pass
    return None

GATEWAY = _gateway()

def key(address: str) -> str | None:

    """The address as it's counted, for the connection limit and for bans: an IPv4 address as it is,
    an IPv6 address as its /64; None for the machine itself and the default gateway, which are never
    banned or limited."""

    ip = ipaddress.ip_address(address)
    if ip.is_loopback or address == GATEWAY:
        return None
    return str(ipaddress.ip_network(f"{ip}/64", strict=False)) if ip.version == 6 else address

def admit(key: str) -> bool:

    """Count a new connection from this address (as key gives it), unless it already has MAX_OPEN
    open (MAX_OPEN 0: no limit); the first refusal since it reached the limit is logged."""

    with _lock:
        n = _open.get(key, 0)
        if n < MAX_OPEN or MAX_OPEN <= 0:
            _open[key] = n + 1
            return True
        first = key not in _full
        _full.add(key)
    if first:
        log(f"too many connections from {key}: {MAX_OPEN} open; resetting new ones")
    return False

def release(key: str) -> None:

    """One of this address's counted connections has closed."""

    with _lock:
        n = _open.pop(key, 0) - 1
        if n > 0:
            _open[key] = n
        _full.discard(key)

def reset(conn: socket.socket) -> None:

    """Close a refused connection with a reset (SO_LINGER 0 makes close() send one) rather than an
    orderly close, before the server has read anything from it."""

    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    conn.close()
