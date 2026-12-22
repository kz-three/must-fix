"""VulnCheck's API: GET requests with a 12-hour cache and a throttle per process (vulncheck_get, and
nvd_get for VulnCheck's mirror of the NVD 2.0 API), downloads of its daily backups, and whether its paid
data is to be used (paid_on).

Python 3.10+ standard library only.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

import core

VULNCHECK_API = "https://api.vulncheck.com"

# In-memory cache of VulnCheck API responses (the NVD mirror and, with VULNCHECK_PAID, the paid
# indices), kept for 12 hours and keyed by path and parameters. It's per process and shared by threads
# without a lock; at worst two threads fetch the same response.

_api_cache: dict = {}
API_CACHE_SECONDS = 12 * 3600

# Requests to VulnCheck are spaced at least MIN_REQUEST_GAP seconds apart within this process: at most
# ~600 VulnCheck requests a minute (the Community limit is 1,000). The MCP server and the scheduler
# each throttle separately, so together they can exceed that; vulncheck_get retries when VulnCheck
# answers HTTP 429.

_throttle_lock = threading.Lock()
_last_request = [0.0]
MIN_REQUEST_GAP = 0.1

def _throttle() -> None:

    """Wait until MIN_REQUEST_GAP has passed since this process's previous VulnCheck request. The lock
    is held while sleeping, so concurrent threads take their turns one after another."""

    with _throttle_lock:
        wait = _last_request[0] + MIN_REQUEST_GAP - time.time()
        if wait > 0:
            time.sleep(wait)
        _last_request[0] = time.time()

def nvd_get(path: str, params: dict, token: str) -> dict:

    """GET from VulnCheck's NVD 2.0 API mirror (works with a free Community token), cached for 12h."""

    return vulncheck_get(f"/rest/json/{path}", params, token)

def vulncheck_get(path: str, params: dict, token: str, cache: bool = True) -> dict | list:

    """GET a VulnCheck API path ('/rest/json/cves/2.0', '/v3/index/exploits') with these query
    parameters, cached for 12h unless `cache` is False (for responses kept elsewhere, such as the
    records matching.refresh_kev_store stores). An error status raises urllib.error.HTTPError, e.g.
    402 for data the token's plan doesn't include."""

    key = (path, tuple(sorted(params.items())))
    hit = _api_cache.get(key) if cache else None
    if hit and time.time() - hit[0] < API_CACHE_SECONDS:
        return hit[1]

    # Up to five attempts. VulnCheck Community allows 1,000 requests a minute and answers HTTP 429
    # beyond that, so a 429 is retried after 5, 10, 15 and 20 seconds; any other error is raised at
    # once.

    req = urllib.request.Request(f"{VULNCHECK_API}{path}?{urllib.parse.urlencode(params)}",
                                 headers={"Authorization": f"Bearer {token}", "User-Agent": core.USER_AGENT})
    for attempt in range(5):
        _throttle()
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                d = json.load(r)
            break
        except urllib.error.HTTPError as e:
            if e.code != 429 or attempt == 4:
                raise
            time.sleep(5 * (attempt + 1))

    # The cache is simply emptied once it holds more than 5,000 responses, to bound its memory.

    if cache:
        if len(_api_cache) > 5000:
            _api_cache.clear()
        _api_cache[key] = (time.time(), d)
    return d

def download_backup(index: str, zpath: Path, mpath: Path, token: str) -> None:

    """Download the current VulnCheck backup of an index (vulncheck-kev, ransomware, botnets). The API
    answers with a download URL and the archive's SHA-256; the archive is fetched, checked against
    that hash (when one is given) and must open as a zip file before it replaces the cached copy. The
    metadata file records the hash, VulnCheck's date and the download time; must-fix itself doesn't
    read it. An error status raises urllib.error.HTTPError, e.g. 402 for an index the token's plan
    doesn't include."""

    req = urllib.request.Request(f"{VULNCHECK_API}/v3/backup/{index}",
                                 headers={"Authorization": f"Bearer {token}", "User-Agent": core.USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as r:
        info = json.load(r)["data"][0]
    req = urllib.request.Request(info["url"], headers={"User-Agent": core.USER_AGENT})
    with urllib.request.urlopen(req, timeout=300) as r:
        blob = r.read()

    digest = hashlib.sha256(blob).hexdigest()
    if info.get("sha256") and digest != info["sha256"]:
        raise RuntimeError(f"checksum mismatch on the downloaded {index} archive")
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        bad = z.testzip()
    if bad is not None:
        raise RuntimeError(f"the downloaded {index} archive is corrupt ({bad})")

    core.atomic_write(zpath, blob, 0o644)
    core.atomic_write(mpath, json.dumps({"sha256": digest, "date_added": info.get("date_added"),
                                         "downloaded_at": core.now_iso()}), 0o644)

def paid_on() -> bool:

    """Whether VULNCHECK_PAID is on ('true', '1', 'yes' or 'on'). It's read at each call, so a
    process can switch it."""

    return os.environ.get("VULNCHECK_PAID", "").strip().lower() in ("1", "true", "yes", "on")

def failure(e: Exception) -> str:

    """How a request failed, for a warning: 'HTTP 402' for an error status, else the error's text."""

    return f"HTTP {e.code}" if isinstance(e, urllib.error.HTTPError) else str(e)
