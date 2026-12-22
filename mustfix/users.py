#!/usr/bin/env python3

"""The MCP server's users, each with a token and a role, and the command that manages them.

  python3 users.py add <email> [--role admin|user]   add a user (role user by default); prints their token
  python3 users.py list                              each user: email, role, created, last used
  python3 users.py revoke <email>                    delete a user; their token stops working
  python3 users.py reissue <email>                   a new token for a user, printed; the old one stops working

A user is identified by their email address, which appears in the log line of each of their tool
calls; nothing is sent to it. The role is admin (everything) or user (checks, uploads, CVE details
without the server's own machines, product search and help; see mcp_server.py). A token is shown only
when it's made: add and reissue print it and nothing else on standard output. Tokens don't expire; an
admin revokes or reissues them. Changes apply from the MCP server's next request, without a restart.

Python 3.10+ standard library only.
"""

from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
from pathlib import Path

# Make core.py, which sits next to this file, importable however it's started.

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core  # noqa: E402

# The users file: {email: {"role": "admin" | "user", "hash": the token's SHA-256 in hex, "created":
# "YYYY-MM-DD", "last_used": "YYYY-MM-DD" or ""}}, mode 0600. Only the hash is stored: a token is 256
# random bits, not a password, so a plain SHA-256 can't be reversed and a slow hash would add nothing.
# Writers take an exclusive lock on users.lock next to it and replace the file in one rename, so
# readers, which don't lock, always see a complete file. An email must look like name@domain.tld,
# with nothing in it that could break a log line.

USERS = Path(os.environ.get("DATA_DIR", "/data")) / "users" / "users.json"
ROLES = ("admin", "user")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$")

# The MCP server's copy of the file, as (key, data), read again whenever the file has been replaced.
# The key is the file's modification time, size and inode, so that a change in the same clock tick as
# the previous one is still seen: a revoked or reissued token must stop working at once. The pair is
# replaced in one assignment, so threads reading it never see a new key with old data; two threads
# may both read a new file, and either result is right.

_memo: dict = {}

def load() -> dict:

    """The whole users file; empty when it doesn't exist."""

    try:
        return json.loads(USERS.read_text())
    except FileNotFoundError:
        return {}

def _change(fn) -> None:

    """Read the users file, let fn change the data, and replace the file, all under the lock, so that
    concurrent changes (the command, the MCP server's last-use dates) can't lose each other's. When fn
    returns False, the file is left as it is."""

    USERS.parent.mkdir(parents=True, exist_ok=True)
    with open(USERS.with_suffix(".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = load()
        if fn(data) is not False:
            core.atomic_write(USERS, json.dumps(data, indent=1, sort_keys=True), 0o600)

def _token() -> tuple[str, str]:

    """A new token and its SHA-256 in hex."""

    token = secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest()

def add(email: str, role: str) -> str:

    """Add a user and return their token. Raises ValueError, with a message for the admin, for an
    invalid email, an unknown role or an email already present. Emails are kept in lower case."""

    email = email.strip().lower()
    if not EMAIL_RE.match(email):
        raise ValueError(f"not an email address (name@domain.tld): {email!r}")
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}; use {' or '.join(ROLES)}")
    token, digest = _token()

    def put(data: dict) -> None:
        if email in data:
            raise ValueError(f"{email} is already a user; use reissue for a new token")
        data[email] = {"role": role, "hash": digest, "created": dt.date.today().isoformat(), "last_used": ""}

    _change(put)
    return token

def revoke(email: str) -> None:

    """Delete a user. Raises ValueError for an unknown user."""

    email = email.strip().lower()

    def drop(data: dict) -> None:
        if data.pop(email, None) is None:
            raise ValueError(f"no such user: {email}")

    _change(drop)

def reissue(email: str) -> str:

    """Give a user a new token, which replaces the old one, and return it. Raises ValueError for an
    unknown user."""

    email = email.strip().lower()
    token, digest = _token()

    def renew(data: dict) -> None:
        if email not in data:
            raise ValueError(f"no such user: {email}")
        data[email]["hash"] = digest

    _change(renew)
    return token

def find(token: str) -> dict | None:

    """The user a presented token belongs to, as {'email', 'role'}, or None. The token's hash is
    compared with every user's in constant time, so response times don't reveal how much of a guessed
    token was right.

    It also records today as the user's last use. The file is written at most once a day per user:
    the change re-reads the file under the lock and leaves it alone when another request recorded
    today already."""

    try:
        st = USERS.stat()
    except FileNotFoundError:
        return None
    key = (st.st_mtime_ns, st.st_size, st.st_ino)
    if _memo.get("file", (None,))[0] != key:
        _memo["file"] = (key, load())
    users = _memo["file"][1]

    digest = hashlib.sha256(token.encode()).hexdigest()
    email = next((e for e, u in users.items() if hmac.compare_digest(u["hash"], digest)), None)
    if email is None:
        return None

    # A user revoked since the file was read isn't recreated.

    today = dt.date.today().isoformat()
    if users[email]["last_used"] != today:

        def used(data: dict) -> bool:
            if email not in data or data[email]["last_used"] == today:
                return False
            data[email]["last_used"] = today
            return True

        _change(used)
    return {"email": email, "role": users[email]["role"]}

def main() -> int:

    """The command line (see the module docstring), run in the mcp container: docker compose exec mcp
    python3 /app/users.py ... Exit status 2 for usage errors, 1 when a change is refused, with the
    reason on standard error."""

    a = sys.argv[1:]
    try:
        if len(a) in (2, 4) and a[0] == "add" and (len(a) == 2 or a[2] == "--role"):
            print(add(a[1], a[3] if len(a) == 4 else "user"))
            return 0
        if a == ["list"]:
            for email, u in sorted(load().items()):
                print(f"{email} {u['role']} {u['created']} {u['last_used'] or 'never'}")
            return 0
        if len(a) == 2 and a[0] == "revoke":
            revoke(a[1])
            return 0
        if len(a) == 2 and a[0] == "reissue":
            print(reissue(a[1]))
            return 0
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    print(__doc__, file=sys.stderr)
    return 2

if __name__ == "__main__":
    sys.exit(main())
