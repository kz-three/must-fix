"""The MCP server's gate: ASGI middleware that lets a request through only with a user's token, or to a
live upload link, and answers everything else with one bare 401.

- /health: answered only for the machine itself (a client address of 127.0.0.1 or ::1), which is where
  the container's health check comes from.
- /upload/<ticket>: passed to the upload handler while the ticket is live (issued by get_upload_url,
  not used up, not expired); the handler checks it again under its own lock.
- Anything else: needs Authorization: Bearer <token> with a user's token (users.find, which also
  records the day's use). The user, {'email', 'role'}, goes into the request's scope as
  scope['state']['user'], where the MCP tools read it (Starlette's request.state.user), and the
  request goes on to the MCP app.

The bare 401 (deny) has no body and no header but those the HTTP server adds itself (the date and
length; mcp_server.main turns uvicorn's server header off), so it names neither must-fix nor what it
expects, whatever the request asked for. Each one counts towards a ban of its address (bans.failure),
and a valid token clears the address's count (bans.success).

Python 3.10+ standard library, plus anyio (in the MCP server's environment).
"""

from __future__ import annotations

import time

import anyio

import bans
import users

LOOPBACK = ("127.0.0.1", "::1")

def log(msg: str) -> None:

    """Print a timestamped line to stdout, the container log (docker logs must-fix-mcp), in the same
    form as mcp_server.log."""

    print(time.strftime("%Y-%m-%d %H:%M:%S ") + msg, flush=True)

async def deny(scope, send, reason: str) -> None:

    """Answer with the bare 401, log one line, 'auth failed from <address>: <reason>', and count it
    towards a ban of the address. The reason is one of a fixed few (no token, wrong token, unknown
    upload link, health check from outside), and nothing the client sent goes into the line, so a
    client can't make it name another address. The address is the connection's own: mcp_server.main
    turns off uvicorn's reading of X-Forwarded-For."""

    address = (scope.get("client") or [None])[0]
    log(f"auth failed from {address or 'unknown'}: {reason}")
    if address:
        bans.failure(address, reason)
    await send({"type": "http.response.start", "status": 401, "headers": [(b"content-length", b"0")]})
    await send({"type": "http.response.body", "body": b""})

class Auth:

    """The middleware (see the module docstring). `upload` is the upload handler, an ASGI callable,
    and `upload_live(ticket)` says whether a ticket is live."""

    def __init__(self, app, upload, upload_live):

        """Wrap `app`, the MCP SDK's ASGI application."""

        self.app, self.upload, self.upload_live = app, upload, upload_live

    async def __call__(self, scope, receive, send):

        """ASGI entry point. Events other than HTTP requests, such as the server's lifespan events,
        pass straight to the wrapped app."""

        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        path = scope["path"]
        if path == "/health":
            if (scope.get("client") or [""])[0] not in LOOPBACK:
                return await deny(scope, send, "health check from outside")
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-type", b"application/json")]})
            return await send({"type": "http.response.body", "body": b'{"status":"ok"}'})

        if path.startswith("/upload/"):
            if not self.upload_live(path[len("/upload/"):]):
                return await deny(scope, send, "unknown upload link")
            return await self.upload(scope, receive, send)

        # A token is looked up in a worker thread, because users.find may read or write the users
        # file.

        auth = dict(scope.get("headers") or []).get(b"authorization", b"").decode("latin-1")
        token = auth[len("Bearer "):].strip() if auth.startswith("Bearer ") else ""
        if not token:
            return await deny(scope, send, "no token")
        user = await anyio.to_thread.run_sync(lambda: users.find(token))
        if user is None:
            return await deny(scope, send, "wrong token")
        if scope.get("client"):
            bans.success(scope["client"][0])
        scope.setdefault("state", {})["user"] = user
        await self.app(scope, receive, send)
