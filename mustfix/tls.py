"""HTTPS for must-fix's servers (api.py and mcp_server.py): the TLS context they serve with.

They serve HTTPS when TLS_CERT exists, and plain HTTP otherwise. The folder TLS_DIR in .env (data/tls
by default, or e.g. /etc/letsencrypt) is mounted read-only at /tls; the TLS_CERT and TLS_KEY settings
name the certificate chain and its private key inside it, by default fullchain.pem and privkey.pem, as
certbot names them.

Python 3.15+ standard library only (SSLContext.set_groups), with OpenSSL 3.5 or later (see GROUPS).
"""

from __future__ import annotations

import os
import ssl
import threading
from pathlib import Path

TLS_CERT = Path("/tls") / os.environ.get("TLS_CERT", "fullchain.pem")
TLS_KEY = Path("/tls") / os.environ.get("TLS_KEY", "privkey.pem")

# The key exchange groups the servers accept, in OpenSSL's group list syntax: the post-quantum hybrid
# X25519MLKEM768 (X25519 combined with ML-KEM-768), else P-384. The '/' puts them in separate tuples,
# so OpenSSL chooses X25519MLKEM768 whenever the client supports it, even when the client sent its key
# share for P-384 first (the server then asks it for an X25519MLKEM768 key share). An OpenSSL that
# doesn't know one of them (before 3.5) refuses the whole list: set_groups raises ssl.SSLError, and
# the server doesn't start rather than serve without it.

GROUPS = "X25519MLKEM768/secp384r1"

def context() -> ssl.SSLContext | None:

    """The servers' TLS context, or None (plain HTTP) when TLS_CERT doesn't exist.

    The profile follows the NSA's advisory of December 2026: TLS 1.3 only; key exchange on the
    post-quantum hybrid X25519MLKEM768, which the advisory asks for, or on P-384 for clients without
    it (GROUPS), because 256-bit curves on their own (X25519, P-256) are no longer trusted; and the
    server's cipher order, not the client's (Python's default for every context), which puts
    AES-256-GCM first.

    A renewed certificate is used without a restart. During each handshake, before the certificate is
    sent, the server-name callback compares the certificate file's modification time with the one
    loaded; when it has changed, a context loaded from the new files serves that connection and the
    following ones. A renewal caught half-written, with certificate and key not matching, fails to
    load: the previous context stays, with a warning in the log, and the next handshake tries again. A
    lock serialises the check, since the API runs handshakes in several threads at once."""

    if not TLS_CERT.exists():
        return None

    def load() -> ssl.SSLContext:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_groups(GROUPS)
        ctx.load_cert_chain(TLS_CERT, TLS_KEY)
        return ctx

    lock = threading.Lock()
    current = [TLS_CERT.stat().st_mtime, load()]

    def use_current(conn, server_name, ctx) -> None:
        with lock:
            try:
                mtime = TLS_CERT.stat().st_mtime
                if mtime != current[0]:
                    current[:] = [mtime, load()]
            except (OSError, ssl.SSLError) as e:
                print(f"warning: couldn't load the renewed TLS certificate ({e}); still using the previous one",
                      flush=True)
            conn.context = current[1]

    current[1].sni_callback = use_current
    return current[1]
