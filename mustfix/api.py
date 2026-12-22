#!/usr/bin/env python3

"""Must-fix API for LAN hosts (runs in the api container).

  POST /v1/must-fix/<host>[?format=md|json]
      Authorization: Bearer <LAN_TOKEN>
      Body: dpkg package list (see send-inventory.sh) or a CycloneDX/SPDX SBOM (JSON)
  -> stores the list (so the daily report re-checks it) and returns that host's
     must-fix report immediately.

  GET /health

It serves HTTPS when a certificate is configured (see tls.context), and plain HTTP otherwise.
The list is scanned by the Trivy client against the Trivy server (the trivy-server service), at most
API_CONCURRENT_SCANS lists at once, and the report lists the findings whose CVE is on VulnCheck KEV,
VulnCheck's list of known exploited vulnerabilities.

Python standard library only. Server, a ThreadingHTTPServer, handles each connection in its own
thread, with the limits on clients' connections it shares with the MCP server (connections.py): at
most CONNECTIONS_PER_ADDRESS connections from one address (Server), and time limits on the TLS
handshake, the request's headers and its body (Handler), so that no client can hold connections open
indefinitely.
"""

from __future__ import annotations

import hmac
import io
import json
import os
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# Make the other must-fix modules, which sit next to this file, importable however it's started.

sys.path.insert(0, str(Path(__file__).resolve().parent))
import connections  # noqa: E402
import core  # noqa: E402
import exploitation  # noqa: E402
import inventory  # noqa: E402
import reporting  # noqa: E402
import tls  # noqa: E402

# Settings from the container environment. LAN_TOKEN (required) is the shared secret that LAN hosts
# send as a bearer token. Submitted lists are stored in /data/inventories, the KEV list in /data/kev.

LAN_TOKEN = os.environ["LAN_TOKEN"]
VULNCHECK_TOKEN = os.environ.get("VULNCHECK_API_TOKEN", "")
DATA = Path(os.environ.get("DATA_DIR", "/data"))
INVENTORIES, KEV_DIR = DATA / "inventories", DATA / "kev"
KEV_MAX_AGE = float(os.environ.get("KEV_MAX_AGE_HOURS") or 12)

def _concurrent_scans() -> int:

    """API_CONCURRENT_SCANS from the environment, 2 when unset or empty: a whole number of at least 1,
    or the API doesn't start."""

    value = os.environ.get("API_CONCURRENT_SCANS") or "2"
    try:
        n = int(value)
    except ValueError:
        n = 0
    if n < 1:
        raise ValueError(f"API_CONCURRENT_SCANS must be a whole number of at least 1, got {value!r}")
    return n

# Request bodies up to 20 MB. At most API_CONCURRENT_SCANS Trivy scans run at once (SCAN_SLOTS), so a
# burst of submissions can't overload this container, whose memory API_MEMORY_LIMIT limits, or the
# Trivy server. KEV_LOCK serialises loading the KEV list (see get_kev).

MAX_BODY = 20 * 1024 * 1024
SCAN_SLOTS = threading.Semaphore(_concurrent_scans())
KEV_LOCK = threading.Lock()

def log(msg: str) -> None:

    """Print a timestamped line to stdout, the container log (docker logs must-fix-api)."""

    print(time.strftime("%Y-%m-%d %H:%M:%S ") + msg, flush=True)

def get_kev():

    """The KEV list as ({CVE ID: KEV details}, metadata), refreshed from VulnCheck when the copy in
    /data/kev is older than KEV_MAX_AGE hours. KEV_LOCK makes concurrent requests wait for one
    refresh instead of downloading it several times."""

    with KEV_LOCK:
        return exploitation.load_kev(KEV_DIR, VULNCHECK_TOKEN, KEV_MAX_AGE, log)

def store_inventory(host: str, raw: bytes, kind: str) -> None:

    """Save a host's list as /data/inventories/<host>.txt (dpkg inventory format) or <host>.sbom.json
    (SBOM), and delete the file of the other kind, so the nightly run (must_fix.py) checks only the
    latest submission. The write is atomic, so must_fix.py never reads a partly written file."""

    name, other = (f"{host}.txt", f"{host}.sbom.json") if kind == "dpkg" else (f"{host}.sbom.json", f"{host}.txt")
    core.atomic_write(INVENTORIES / name, raw, 0o640)
    (INVENTORIES / other).unlink(missing_ok=True)

class _Slow(TimeoutError):

    """A part of a request, its headers or its body, didn't arrive in time; the message says which, as
    the log line gives it."""

class _Reader(socket.SocketIO):

    """What Handler reads a request through: each read from the socket may take only the time left
    until the current deadline, which wait sets, so that a request sent a little at a time can't
    extend its time, as a timeout on each read would let it (StreamRequestHandler.timeout starts again
    with every byte). A read past the deadline raises _Slow. Python's ssl module applies a socket's
    timeout to a read of a TLS socket as one deadline too, however many bytes trickle in. Between reads
    the socket has no timeout, so that writing the answer isn't limited, however long it takes."""

    def __init__(self, sock: socket.socket):
        super().__init__(sock, "rb")
        self.sock = sock

    def wait(self, seconds: float, late: str) -> None:

        """Expect the next part of the request within `seconds` from now; `late` says what didn't arrive
        if it doesn't come in time."""

        self.deadline, self.late = time.monotonic() + seconds, late

    def readinto(self, b):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise _Slow(self.late)
        self.sock.settimeout(left)
        try:
            return super().readinto(b)
        except TimeoutError:
            raise _Slow(self.late) from None
        finally:
            self.sock.settimeout(None)

class Handler(BaseHTTPRequestHandler):

    """Handles one connection, which carries one HTTP request: the API answers with HTTP/1.0 and closes
    the connection after its answer. The Server header names only this API, not the Python version."""

    server_version = "must-fix-api/1.0"
    sys_version = ""

    def setup(self):

        """Prepare the connection. With HTTPS, the TLS handshake comes first, here in the request's own
        thread rather than in the server's one accepting thread, and must complete within
        TLS_HANDSHAKE_SECONDS: ssl applies the socket's timeout to the whole handshake as one deadline.
        A handshake that doesn't complete in time, or whose client closes the connection meanwhile (an
        end of file, which a read of the TLS socket would take as an empty request), leaves nothing to
        answer: handle does nothing, and the connection is closed without a log line. Any other
        handshake failure, such as a client without TLS 1.3, raises, and socketserver logs it.

        Then the request line and headers must arrive within HEADER_SECONDS of the end of the
        handshake, or over plain HTTP of the start of this thread, right after the connection was
        accepted (_Reader)."""

        self.ready = True
        if isinstance(self.request, ssl.SSLSocket):
            self.request.settimeout(connections.TLS_HANDSHAKE_SECONDS)
            try:
                self.request.do_handshake()
            except (TimeoutError, ssl.SSLEOFError):
                self.ready = False
            self.request.settimeout(None)

        # StreamRequestHandler's own rfile is closed before it's replaced, because each reader that
        # makefile makes keeps the socket from really closing until that reader is closed.

        super().setup()
        self.rfile.close()
        self.rfile = io.BufferedReader(_Reader(self.connection))
        self.rfile.raw.wait(connections.HEADER_SECONDS,
                            f"no complete request headers within {connections.HEADER_SECONDS:g} seconds")

    def handle(self):

        """Handle the request, unless the TLS handshake didn't complete (see setup)."""

        if self.ready:
            super().handle()

    def log_message(self, fmt, *args):

        """Log each request (client address, request line, status) with log()'s timestamp."""

        log(f"{self.client_address[0]} {fmt % args}")

    def log_error(self, fmt, *args):

        """Log an error as log_message does, except a request that didn't arrive in time:
        http.server's handle_one_request catches the TimeoutError of a read and logs it as 'Request
        timed out: <the error>', and for _Reader's _Slow the line 'closed a slow connection from
        <address>: <what didn't arrive in time>', worded as the MCP server words it, replaces that.
        handle_one_request then ends the request, and the connection is closed."""

        if args and isinstance(args[0], _Slow):
            log(f"closed a slow connection from {self.client_address[0]}: {args[0]}")
        else:
            super().log_error(fmt, *args)

    def send(self, code: int, body: str, ctype: str = "text/plain; charset=utf-8") -> None:

        """Send a complete response with the given status, body and content type."""

        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def fail(self, code: int, msg: str, as_json: bool) -> None:

        """Send an error as {"error": msg} for JSON clients, otherwise as an 'error: msg' line."""

        if as_json:
            self.send(code, json.dumps({"error": msg}) + "\n", "application/json")
        else:
            self.send(code, f"error: {msg}\n")

    def do_GET(self):

        """GET /health for the container health check; any other GET is not found."""

        if self.path == "/health":
            self.send(200, json.dumps({"status": "ok"}) + "\n", "application/json")
        else:
            self.send(404, "not found\n")

    def do_POST(self):

        """POST /v1/must-fix/<host>: validate and store the package list, scan it and return the host's
        report. Errors are answered in the requested format."""

        url = urllib.parse.urlsplit(self.path)
        as_json = urllib.parse.parse_qs(url.query).get("format", ["md"])[0] == "json"
        parts = url.path.strip("/").split("/")
        if len(parts) != 3 or parts[:2] != ["v1", "must-fix"]:
            return self.fail(404, "use POST /v1/must-fix/<host>", as_json)
        host = parts[2]

        # The token is checked before the body is read, and compared in constant time so response
        # times don't reveal how much of a guessed token was right. The host name becomes a file name,
        # so it must match inventory.HOST_RE.

        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), f"Bearer {LAN_TOKEN}".encode()):
            return self.fail(401, "missing or wrong token", as_json)
        if not inventory.HOST_RE.match(host):
            return self.fail(400, "invalid host name", as_json)

        # The body needs a Content-Length and may be 1 byte to MAX_BODY. It must arrive within
        # BODY_SECONDS of the end of the headers (_Reader).

        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.fail(411, "Content-Length required", as_json)
        if length <= 0 or length > MAX_BODY:
            return self.fail(413, f"body must be 1 byte to {MAX_BODY // 1048576} MB", as_json)
        self.rfile.raw.wait(connections.BODY_SECONDS,
                            f"request body not complete within {connections.BODY_SECONDS:g} seconds")
        raw = self.rfile.read(length)

        # A body starting with '{' is an SBOM, anything else the dpkg inventory format. The list is
        # validated and converted before it's stored, so an unusable list never replaces the host's
        # last good one; it's stored before the scan, so the nightly run checks it even if this scan
        # fails.

        started = time.time()
        kind = inventory.detect_kind(raw)
        try:
            doc, info = inventory.load_inventory(host, raw, kind)
        except inventory.InventoryError as e:
            return self.fail(400, str(e), as_json)
        store_inventory(host, raw, kind)

        # Wait up to five minutes for one of the scan slots. Failure details go to the container log,
        # not to the client.

        if not SCAN_SLOTS.acquire(timeout=300):
            return self.fail(503, "server busy, try again shortly", as_json)
        try:
            kev, kev_meta = get_kev()
            rows = inventory.scan_sbom(doc, timeout=600)
        except Exception as e:
            log(f"{host}: scan failed: {e}")
            return self.fail(500, "scan failed; see the api container log", as_json)
        finally:
            SCAN_SLOTS.release()

        # The report keeps the findings whose CVE is on the KEV list, grouped by the update that fixes
        # them; it's returned as JSON (with the KEV details) or as Markdown, which says what the exploitation
        # evidence's short words mean when the report lists an exploited CVE (reporting.evidence_note).

        received = time.strftime("%Y-%m-%d %H:%M", time.gmtime()) + " UTC"
        report = reporting.build_host_report(host, rows, kev, source="submitted package list",
                                             os_name=info.get("os"), inventory_time=received)
        c = report["counts"]
        log(f"{host}: {info['packages']} packages ({kind}), {c['must_fix_actions']} must-fix updates, "
            f"{c['exploited_no_fix_cves']} exploited without fix, {time.time() - started:.1f}s")

        if as_json:
            return self.send(200, json.dumps({"kev": kev_meta, "report": report}, indent=1) + "\n",
                             "application/json")
        note = reporting.evidence_note([report])
        md = (f"# Must-fix vulnerabilities: {host}\n\n"
              "\"Must fix\" means installed software is affected by a CVE that VulnCheck reports as "
              f"exploited in the wild (VulnCheck KEV, {kev_meta['cves']} CVEs, downloaded "
              f"{kev_meta['file_time'][:16].replace('T', ' ')} UTC, {reporting.data_used([report])}), and an update "
              "exists.\n\n"
              + (note + "\n\n" if note else "")
              + reporting.render_host_markdown(report))
        self.send(200, md + "\n", "text/markdown; charset=utf-8")

class Server(ThreadingHTTPServer):

    """The API's HTTP server: a thread per connection, as ThreadingHTTPServer has, and at most
    connections.MAX_OPEN connections from one address at once. verify_request, which socketserver calls
    in the accepting thread right after accepting a connection, before the request's thread starts and
    so before any TLS, lets one from the machine itself or the default gateway through uncounted,
    counts one that connections.admit accepts, and resets any other (connections.reset).
    close_request, which socketserver calls once for every accepted connection, refused or not, closes
    it and releases a counted one's place. `counted` maps each counted connection to its address as
    connections.key gives it: the accepting thread adds a connection, and the thread that closes it
    removes it. handle_error logs a request that ended in an error."""

    def __init__(self, address, handler):
        super().__init__(address, handler)
        self.counted: dict[socket.socket, str] = {}

    def verify_request(self, request, client_address):
        key = connections.key(client_address[0])
        if key is None:
            return True
        if connections.admit(key):
            self.counted[request] = key
            return True
        connections.reset(request)
        return False

    def close_request(self, request):
        super().close_request(request)
        key = self.counted.pop(request, None)
        if key is not None:
            connections.release(key)

    def handle_error(self, request, client_address):

        """Log a request that ended in an error, which socketserver calls in the request's thread while
        the error is being handled. An error the connection caused, a client that reset it, went away
        before its answer was written or failed the TLS handshake (such as a client without TLS 1.3),
        is a ConnectionError or an ssl.SSLError and gets one line, 'connection error from <address>:
        <error>'. Anything else is a fault in the API itself and gets socketserver's traceback."""

        e = sys.exc_info()[1]
        if isinstance(e, (ConnectionError, ssl.SSLError)):
            log(f"connection error from {client_address[0]}: {e}")
        else:
            super().handle_error(request, client_address)

def main():

    """Serve on port 8090 (published as API_PORT in docker-compose.yml; with host networking, the
    host's own port 8090), over HTTPS when a certificate is configured. The KEV list is loaded at
    start so the first request is quick; if it can't be downloaded yet, the API starts anyway and
    tries again on the first request."""

    INVENTORIES.mkdir(parents=True, exist_ok=True)
    try:
        get_kev()
    except RuntimeError as e:
        log(f"warning: {e} (will retry on the first request)")

    # With HTTPS, the listening socket is wrapped so that every connection it accepts is TLS. The
    # handshake isn't done on accepting, which happens in the server's one accepting thread, but at the
    # start of the request's own thread (Handler.setup): a client that connects and never completes the
    # handshake then holds up only its own thread, for at most TLS_HANDSHAKE_SECONDS.

    srv = Server(("0.0.0.0", 8090), Handler)
    ctx = tls.context()
    if ctx:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    log(f"must-fix API listening on :8090 ({'HTTPS' if ctx else 'plain HTTP'})")
    srv.serve_forever()

if __name__ == "__main__":
    main()
