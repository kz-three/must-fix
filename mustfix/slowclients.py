"""The MCP server's limits on slow clients, so that a client can't hold a connection open indefinitely,
without a token, by sending a request a little at a time or not at all. uvicorn has no such limits,
its keep-alive timer only runs while no byte arrives between requests, and every open connection
takes one of the process's file descriptors.

- A request's headers must arrive within HEADER_SECONDS (default 10) of the server starting to wait
  for them: when the connection is ready (after the TLS handshake), and again after each answer on a
  kept-alive connection.
- Its body must arrive within BODY_SECONDS (default 60) of its headers. A request whose headers and
  body arrived in time isn't limited, however long its answer takes.
- A connection whose request is answered before its body has all arrived (refused for a missing
  token, or by the MCP SDK for announcing more than 4 MiB) is closed once answered: nothing more on it
  would be read.
- A TLS handshake must complete within TLS_HANDSHAKE_SECONDS (default 10; asyncio's own default is
  60), set by limit_tls_handshake.

A connection that misses either of the first two limits is closed, logged as 'closed a slow
connection from <address>: ...', and counted towards a ban of its address (bans.failure), as a refused
request is. The three times are settings in connections.py (HEADER_SECONDS, BODY_SECONDS and
TLS_HANDSHAKE_SECONDS), which the API's limits use too.

Protocol is uvicorn's HTTP/1.1 protocol (h11) with these limits added; mcp_server.main gives it to
uvicorn as its http protocol class. It overrides uvicorn's connection_made, data_received,
on_response_complete and connection_lost, and reads h11's state of the client's side: IDLE while a
request's headers are awaited, SEND_BODY while its body is.
"""

from __future__ import annotations

import asyncio.constants
import time

import h11
from uvicorn.protocols.http.h11_impl import H11Protocol

import bans
import connections

def log(msg: str) -> None:

    """Print a timestamped line to stdout, the container log (docker logs must-fix-mcp), in the same
    form as mcp_server.log."""

    print(time.strftime("%Y-%m-%d %H:%M:%S ") + msg, flush=True)

def limit_tls_handshake() -> None:

    """Give every TLS handshake the server starts from now on connections.TLS_HANDSHAKE_SECONDS to
    complete. uvicorn passes no handshake limit to asyncio, so asyncio uses its module-wide default,
    asyncio.constants.SSL_HANDSHAKE_TIMEOUT, which it reads as each connection starts its handshake;
    this sets that default for the whole process, which serves nothing else over TLS."""

    asyncio.constants.SSL_HANDSHAKE_TIMEOUT = connections.TLS_HANDSHAKE_SECONDS

class Protocol(H11Protocol):

    """uvicorn's h11 protocol with the limits on headers and bodies (see the module docstring).
    _waiting is what the pending timer, _timer, waits for: 'headers', 'body', or None with no timer."""

    _timer = None
    _waiting = None

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        self._follow()

    def data_received(self, data: bytes) -> None:
        super().data_received(data)
        self._follow()

    def on_response_complete(self) -> None:

        # After an answer, uvicorn starts the next request on a kept-alive connection; when that
        # request's headers are already here (sent with the previous one), self.cycle is a new one.
        # When it's still the answered request's and the client is still sending its body, the
        # connection is closed: uvicorn would only read and drop that body.

        cycle = self.cycle
        super().on_response_complete()
        if self.transport.is_closing():
            return
        if self.cycle is cycle and self.conn.their_state is h11.SEND_BODY:
            self._stop()
            self.transport.close()
        else:
            self._follow()

    def connection_lost(self, exc) -> None:
        self._stop()
        super().connection_lost(exc)

    def _follow(self) -> None:

        """Wait for what the client is to send next: a request's headers, then its body, nothing
        while its answer is being made. A timer already running for the same part keeps running, so
        the bytes of a request that comes a little at a time don't extend its time."""

        state = self.conn.their_state
        if state is h11.IDLE:
            if self._waiting != "headers":
                self._wait("headers", connections.HEADER_SECONDS)
        elif state is h11.SEND_BODY:
            if self._waiting != "body":
                self._wait("body", connections.BODY_SECONDS)
        else:
            self._stop()

    def _wait(self, part: str, seconds: float) -> None:

        """Start waiting `seconds` for a request's headers or body."""

        self._stop()
        self._waiting = part
        self._timer = self.loop.call_later(seconds, self._expired)

    def _stop(self) -> None:

        """Stop waiting: what was awaited arrived, or the connection is gone."""

        if self._timer is not None:
            self._timer.cancel()
        self._timer = self._waiting = None

    def _expired(self) -> None:

        """The time for the awaited part has run out: close the connection if that part still hasn't
        all arrived, and count it towards a ban of its address."""

        part = self._waiting
        self._timer = self._waiting = None
        late = {"headers": h11.IDLE, "body": h11.SEND_BODY}.get(part)
        if self.transport.is_closing() or self.conn.their_state is not late:
            return
        address = self.client[0] if self.client else None
        log(f"closed a slow connection from {address or 'unknown'}: " + (
            f"no complete request headers within {connections.HEADER_SECONDS:g} seconds" if part == "headers"
            else f"request body not complete within {connections.BODY_SECONDS:g} seconds"))
        if address:
            bans.failure(address, f"slow request {part}")
        self.transport.close()
