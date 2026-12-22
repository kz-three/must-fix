"""Free-text search over NVD's product dictionary (like `apt search`, for NVD product IDs).

Once a week the NVD CPE 2.0 dictionary feed (~85 MB, ~2.5 million entries) is downloaded and
condensed into a local SQLite index (data/cache/products.sqlite):
  products      one row per product: part, vendor, product, readable title, number of versions
  versions      the versions NVD knows for each product (to tell "version known" offline)
  products_fts  full-text index over title, vendor and product (SQLite FTS5)
  words         every word of the products' titles, vendors and products
  word_deletes  those words' forms with letters deleted, to find the words near a misspelt one
The last two are for guessing what a misspelt or misspaced name means (correct, join and split, from
spelling.py).

search("dnsmasq") -> [{'cpe': 'cpe:2.3:a:thekelleys:dnsmasq', 'title': 'Thekelleys Dnsmasq', ...}, ...]

A product ID is cpe:2.3:<part>:<vendor>:<product>, the first five fields of NVD's CPE names; a
product is identified by (part, vendor, product).
"""

from __future__ import annotations

import fcntl
import json
import math
import os
import re
import sqlite3
import tarfile
import threading
import time
import urllib.request
from pathlib import Path

import spelling

# The feed is a static file, not the rate-limited NVD API. The index is rebuilt from it when it's
# older than REFRESH_SECONDS or lacks spelling.py's word tables (see _fresh). _build_lock lets one
# thread of this process build at a time, and _building is set while a build runs, so ensure_index
# doesn't start another meanwhile; other containers sharing the cache directory are kept out by a file
# lock (products.lock).

FEED = "https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz"
CACHE = Path(os.environ.get("DATA_DIR", "/data")) / "cache"
DB = CACHE / "products.sqlite"
REFRESH_SECONDS = 7 * 86400
USER_AGENT = "must-fix/1.0"
_build_lock = threading.Lock()
_building = threading.Event()

# _SPLIT splits a CPE name on colons that aren't escaped with a backslash. _NOISE holds words that say
# little about which product a name means ("server", "x64", "community"); searches can drop them.
# Query words of up to _SHORT characters must match whole words: as prefixes they match far too much
# ('jq' would find jQuery, 'make' Quiz Maker, 'mc' mcp-memory-service).

_SPLIT = re.compile(r"(?<!\\):")
_SHORT = 4
_NOISE = {"x64", "x86", "amd64", "arm64", "64", "32", "bit", "lts", "edition", "version", "the", "for",
          "server", "client", "community", "enterprise", "free", "pro", "desktop", "app", "application"}

def _unescape(v: str) -> str:

    """Remove the backslash escapes from a CPE field."""

    return re.sub(r"\\(.)", r"\1", v)

# --------------------------------------------------------------------------- building the index

def ready() -> bool:

    """True once the index exists. A rebuild replaces the file in one rename, so it stays usable
    while a new one is being built."""

    return DB.exists()

def _fresh() -> bool:

    """Whether the index exists, is less than REFRESH_SECONDS old and has spelling.py's word tables."""

    if not DB.exists() or time.time() - DB.stat().st_mtime > REFRESH_SECONDS:
        return False
    with _connect() as db:
        return db.execute("SELECT 1 FROM sqlite_master WHERE name = 'words'").fetchone() is not None

def ensure_index(log=print, background: bool = False) -> bool:

    """Build or refresh the index if it's missing, older than a week or without the word tables
    (_fresh). With background=True a refresh runs in a thread while the existing index keeps serving.
    Returns True if usable now.

    _building is checked before a thread starts, so two calls at the same moment can both start
    one; _build_safely's lock and freshness check make the second return without building."""

    if not _fresh() and not _building.is_set():
        if background:
            threading.Thread(target=_build_safely, args=(log,), daemon=True).start()
        else:
            _build_safely(log)
    return DB.exists()

def _build_safely(log) -> None:

    """Build the index unless another thread or container just did, and log the outcome. Errors are
    logged rather than raised, so a failed build leaves the previous index, if any, in place.
    Freshness is checked again after each lock is taken, because whoever held it may have just built
    the index."""

    with _build_lock:
        if _fresh():
            return
        _building.set()
        CACHE.mkdir(parents=True, exist_ok=True)

        # The file lock is exclusive across containers: another container may be building it.

        lockf = open(CACHE / "products.lock", "w")
        try:
            fcntl.flock(lockf, fcntl.LOCK_EX)
            if _fresh():
                return

            started = time.time()
            log("building the NVD product index (weekly; a minute or two)...")
            n = _build()
            log(f"NVD product index ready: {n} products ({time.time() - started:.0f}s)")
        except Exception as e:
            log(f"warning: couldn't build the NVD product index: {e}")
        finally:
            _building.clear()
            fcntl.flock(lockf, fcntl.LOCK_UN)
            lockf.close()

def _build() -> int:

    """Download the feed and build the index in products.sqlite.part, then rename it over the index.
    Returns the number of products.

    The feed is a tar archive of JSON files. Each entry is one CPE name, a version of a product: it
    adds that version to the product's versions, and its English title, without the version, is a
    candidate for the product's title (the shortest one wins). The word tables (spelling.build) are
    built from the finished products table, before the rename, so a check never sees an index without
    them."""

    # Download to a .part file in 1 MB chunks.

    tgz, tmp = CACHE / "nvdcpe-2.0.tar.gz.part", CACHE / "products.sqlite.part"
    req = urllib.request.Request(FEED, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=600) as r, open(tgz, "wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)

    # A new database file; journaling and syncing are off because it's only put in place once
    # complete.

    tmp.unlink(missing_ok=True)
    db = sqlite3.connect(tmp)
    db.executescript("""
        PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
        CREATE TABLE products (id INTEGER PRIMARY KEY, part TEXT, vendor TEXT, product TEXT, title TEXT,
                               nversions INTEGER, deprecated INTEGER, replaced_by TEXT);
        CREATE TABLE versions (product_id INTEGER, version TEXT);
    """)

    # Per product (by id): its shortest title, number of entries, whether any entry is still in use
    # (not deprecated), and how often each other product replaces its deprecated entries.

    ids: dict[tuple, int] = {}
    titles: dict[int, str] = {}
    counts: dict[int, int] = {}
    live: dict[int, int] = {}
    replaced: dict[int, dict[str, int]] = {}

    try:
        with tarfile.open(tgz) as tf:
            for member in tf:
                if not member.isfile() or not member.name.endswith(".json"):
                    continue
                data = json.load(tf.extractfile(member))
                rows = []

                for p in data.get("products") or []:
                    cpe = p.get("cpe") or {}
                    f = _SPLIT.split(cpe.get("cpeName", ""))
                    if len(f) < 7:
                        continue

                    key = (f[2], f[3], f[4])
                    pid = ids.setdefault(key, len(ids) + 1)
                    version, update = _unescape(f[5]).lower(), _unescape(f[6]).lower()
                    counts[pid] = counts.get(pid, 0) + 1
                    if not cpe.get("deprecated"):
                        live[pid] = 1

                    # Count the other products this entry is replaced by (a product renamed in NVD).

                    for d in cpe.get("deprecatedBy") or []:
                        nf = _SPLIT.split(d.get("cpeName", ""))
                        if len(nf) >= 5 and (nf[3], nf[4]) != (f[3], f[4]):
                            base = ":".join(nf[:5])
                            replaced.setdefault(pid, {})[base] = replaced.get(pid, {}).get(base, 0) + 1

                    # Versions are stored in lower case; one with an update field is stored both
                    # ways, e.g. '9.3' and '9.3p1'.

                    if version not in ("*", "-", ""):
                        rows.append((pid, version))
                        if update not in ("*", "-", ""):
                            rows.append((pid, version + update))

                    title = next((t["title"] for t in cpe.get("titles") or [] if t.get("lang") == "en"), "")
                    t = _strip_version(title, f[5])
                    if t and (pid not in titles or len(t) < len(titles[pid])):
                        titles[pid] = t

                # Versions are written per file, and each file's JSON is released before the next is
                # read, to keep memory use down.

                db.executemany("INSERT INTO versions VALUES (?, ?)", rows)
                del data

        # One row per product: a product without an English title gets 'vendor product'; it counts
        # as deprecated when none of its entries is still in use, and replaced_by is its most frequent
        # replacement.

        db.executemany("INSERT INTO products VALUES (?,?,?,?,?,?,?,?)",
                       ((pid, k[0], k[1], k[2], titles.get(pid) or f"{k[1]} {k[2]}", counts.get(pid, 0),
                         0 if live.get(pid) else 1,
                         max(replaced[pid], key=replaced[pid].get) if pid in replaced else None)
                        for k, pid in ids.items()))

        # The full-text table is contentless (content=''): it holds only the index, with the product
        # id as rowid. Vendor and product are indexed as words (underscores become spaces).

        db.executescript("""
            CREATE INDEX versions_idx ON versions (product_id, version);
            CREATE INDEX products_vp ON products (vendor, product);
            CREATE INDEX products_p ON products (product);
            CREATE VIRTUAL TABLE products_fts USING fts5(title, vendor, product, content='', tokenize='unicode61');
        """)
        db.executemany("INSERT INTO products_fts (rowid, title, vendor, product) VALUES (?, ?, ?, ?)",
                       ((pid, titles.get(pid) or "", _words(k[1]), _words(k[2])) for k, pid in ids.items()))
        spelling.build(db)
        db.commit()
    finally:
        db.close()
        tgz.unlink(missing_ok=True)

    os.replace(tmp, DB)
    return len(ids)

def _strip_version(title: str, version: str) -> str:

    """'Thekelleys Dnsmasq 2.90' -> 'Thekelleys Dnsmasq'.

    The title is cut where the entry's version first appears in it (ignoring case), so all of a
    product's entries yield the same title."""

    v = _unescape(version)
    if v not in ("*", "-", "") and v.lower() in title.lower():
        title = title[:title.lower().index(v.lower())]
    return title.strip(" -_:,")

def _words(s: str) -> str:

    """A vendor or product field as words: underscores and backslashes become spaces."""

    return re.sub(r"[_\\]+", " ", s)

# --------------------------------------------------------------------------- searching

def _connect() -> sqlite3.Connection:

    """A read-only connection to the index."""

    return sqlite3.connect(f"file:{DB}?mode=ro", uri=True)

def has_version(base: str, version: str) -> bool:

    """Does NVD's dictionary know this version of cpe:2.3:<part>:<vendor>:<product>?

    The version is compared in lower case. False when the index doesn't exist."""

    f = _SPLIT.split(base)
    if len(f) < 5 or not DB.exists():
        return False
    with _connect() as db:
        return db.execute("SELECT 1 FROM products p JOIN versions v ON v.product_id = p.id WHERE p.part = ? "
                          "AND p.vendor = ? AND p.product = ? AND v.version = ? LIMIT 1",
                          (f[2], f[3], f[4], version.lower())).fetchone() is not None

def has_release_line(base: str, version: str) -> bool:

    """Does NVD's dictionary list a version of this product on the same release line as `version`
    (the same first two numbers: 1.5.0_22 for 1.5.0.321)? A product renamed to a new vendor keeps its
    version line (sun:jre and oracle:jre), while a namesake usually has its own (jenkins:git, the
    Jenkins Git plugin, against Git 2.50). False without two leading numbers, or without the index."""

    f = _SPLIT.split(base)
    m = re.match(r"(\d+\.\d+)", version)
    if len(f) < 5 or not m or not DB.exists():
        return False
    line = m.group(1)
    with _connect() as db:
        rows = db.execute("SELECT v.version FROM products p JOIN versions v ON v.product_id = p.id WHERE p.part = ? "
                          "AND p.vendor = ? AND p.product = ? AND v.version LIKE ? ESCAPE '\\'",
                          (f[2], f[3], f[4], line.replace("_", "\\_") + "%")).fetchall()
    return any(v == line or not v[len(line)].isdigit() for (v,) in rows)

def has_sub_versions(base: str, version: str) -> bool:

    """Does NVD's dictionary list versions of this product that extend this one, e.g. 0.58.1 for 0.58?
    Then the version is presumably a release line rather than a release. False when the index doesn't
    exist."""

    f = _SPLIT.split(base)
    if len(f) < 5 or not DB.exists():
        return False
    prefix = re.sub(r"([\\%_])", r"\\\1", version.lower()) + ".%"
    with _connect() as db:
        return db.execute("SELECT 1 FROM products p JOIN versions v ON v.product_id = p.id WHERE p.part = ? "
                          "AND p.vendor = ? AND p.product = ? AND v.version LIKE ? ESCAPE '\\' LIMIT 1",
                          (f[2], f[3], f[4], prefix)).fetchone() is not None

def _tokens(text: str, drop_noise: bool = False) -> list[str]:

    """Words of a name. Numbers stay in the literal form ('Windows 8.1', 'Exchange 2019' are
    different products); the noise-dropping form also drops them.

    The noise-dropping form drops numbers (also 'v2' and '64bit') and the words in _NOISE, unless
    nothing would be left."""

    if not drop_noise:
        return [t for t in re.findall(r"[a-z0-9]+", text.lower())]
    toks = [t for t in re.findall(r"[a-z0-9]+", text.lower()) if not re.fullmatch(r"v?\d+|\d+bit", t)]
    keep = [t for t in toks if t not in _NOISE]
    return keep or toks

def search(query: str, version: str = "", limit: int = 10, drop_noise: bool = False) -> list[dict]:

    """Ranked NVD products for free text. Each result: cpe, part, vendor, product, title,
    versions (how many NVD knows), has_version (if a version was given), score.

    Also all_words: whether every query word appears in the product's title, vendor or product, at
    least as the start of a word (as a whole word, for words of up to _SHORT characters)."""

    if not DB.exists():
        return []
    toks = _tokens(query, drop_noise)
    if not toks:
        return []
    slug = "_".join(toks)

    with _connect() as db:

        # Exact words, then word prefixes ("postgres" also finds "PostgreSQL"; short words stay whole),
        # then any word as a prefix; results are merged, and the looser queries only run while fewer
        # than 200 rows have been found. bm25 weighs a match in the product field most (6), then the
        # title (4), then the vendor (1).

        pre = lambda t: f'"{t}"' if len(t) <= _SHORT else f'"{t}"*'
        rows = []
        for q in (" ".join(f'"{t}"' for t in toks), " ".join(pre(t) for t in toks),
                  " OR ".join(pre(t) for t in toks)):
            rows += db.execute(
                "SELECT p.id, p.part, p.vendor, p.product, p.title, p.nversions, p.deprecated, p.replaced_by, "
                "bm25(products_fts, 4.0, 1.0, 6.0) FROM products_fts JOIN products p ON p.id = products_fts.rowid "
                "WHERE products_fts MATCH ? ORDER BY bm25(products_fts, 4.0, 1.0, 6.0) LIMIT 200", (q,)).fetchall()
            if len(rows) >= 200:
                break

        # Products whose name is exactly the query (fts ranking can miss these for one-word names).

        rows += db.execute("SELECT id, part, vendor, product, title, nversions, deprecated, replaced_by, 0 "
                           "FROM products WHERE product IN (?, ?)", (slug, slug.replace("_", "-"))).fetchall()

        # Score each product once. bm25 is negative, lower for better matches, so it's negated. Bonuses:
        # established products (more versions in NVD), a product field equal to the query (+25), every
        # query word present (+8; "postgres" counts as present in "postgresql"), NVD knowing the given
        # version (+6). Deprecated products lose 15.

        results, seen = [], set()
        for pid, part, vendor, product, title, nver, deprecated, replaced_by, bm in rows:
            if pid in seen:
                continue
            seen.add(pid)

            words = set(_tokens(f"{title} {_words(vendor)} {_words(product)}"))
            all_words = all(any(w == t or (len(t) > _SHORT and w.startswith(t)) for w in words) for t in toks)
            score = -bm + 1.5 * math.log1p(nver)
            if product.replace("-", "_").lower() == slug:
                score += 25
            if all_words:
                score += 8
            if deprecated:
                score -= 15

            has = None
            if version:
                v = version.lower()
                has = db.execute("SELECT 1 FROM versions WHERE product_id = ? AND version = ? LIMIT 1",
                                 (pid, v)).fetchone() is not None
                if has:
                    score += 6

            results.append({"cpe": f"cpe:2.3:{part}:{vendor}:{product}", "part": part, "vendor": vendor,
                            "product": product, "title": title, "versions": nver, "deprecated": bool(deprecated),
                            "replaced_by": replaced_by, "has_version": has,
                            "all_words": all_words, "score": round(score, 1)})

    results.sort(key=lambda r: -r["score"])
    return results[:limit]

def _name_variants(name: str) -> list[tuple[str, bool]]:

    """Ways to search for a name, most literal first, as (text, drop noise words):
    'FileZilla Server' as is, then without 'server'; 'glib2' -> 'glib'; 'libmbedtls' -> 'mbedtls';
    'dnsmasq-full' -> 'dnsmasq'.

    After the name itself (with and without noise words) come, without noise words: the name without
    a package suffix (-full, -mbedtls, -utils, -dev...), then also without a trailing number, without
    a 'lib' prefix, and without both. Variants of two characters or less are left out."""

    out = [(name, False), (name, True)]
    base = re.sub(r"[-_](full|mini|tiny|basic|nossl|openssl|mbedtls|wolfssl|gnutls|common|bin|utils?|libs?|dev)$",
                  "", name.lower())
    for v in (base, re.sub(r"\d+$", "", base), re.sub(r"^lib", "", base),
              re.sub(r"^lib", "", re.sub(r"\d+$", "", base))):
        if v and len(v) > 2 and (v, True) not in out:
            out.append((v, True))
    return out

def named_exactly(name: str, base: str) -> bool:

    """Whether a name names this product (cpe:2.3:<part>:<vendor>:<product>) exactly: its product, or
    its vendor and product, are the name's words, compared as candidates compares them."""

    f = _SPLIT.split(base)
    slug = "_".join(_tokens(name))
    return len(f) >= 5 and (f[4].replace("-", "_").lower() == slug
                            or "_".join(_tokens(f"{_words(f[3])} {_words(f[4])}")) == slug)

# Guesses at what a misspelt or misspaced name means (spelling.py): each is the name's words with a
# typo corrected (correct), two words joined (join) or a word split in two (split), or None. They're
# None too while the index has no word tables, until it's rebuilt with them (ensure_index).

def _spelling(guess, name: str) -> str | None:

    """spelling.py's guess for a name from the index, opened read-only; None without the index or its
    word tables."""

    if not DB.exists():
        return None
    with _connect() as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE name = 'words'").fetchone() is None:
            return None
        return guess(db, name)

def correct(name: str) -> str | None:

    """The name with its typos corrected (spelling.correct), or None."""

    return _spelling(spelling.correct, name)

def join(name: str) -> str | None:

    """The name with two of its words joined (spelling.join), or None."""

    return _spelling(spelling.join, name)

def split(name: str) -> str | None:

    """The name with words split in two (spelling.split), or None."""

    return _spelling(spelling.split, name)

def exists(base: str) -> bool:

    """Is cpe:2.3:<part>:<vendor>:<product> a product in NVD's dictionary?"""

    f = _SPLIT.split(base)
    if len(f) < 5 or not DB.exists():
        return False
    with _connect() as db:
        return db.execute("SELECT 1 FROM products WHERE part = ? AND vendor = ? AND product = ? LIMIT 1",
                          (f[2], f[3], f[4])).fetchone() is not None

def title(base: str) -> str:

    """The title the index holds for cpe:2.3:<part>:<vendor>:<product>, the one search returns ('Facebook
    Zstandard' for cpe:2.3:a:facebook:zstandard); '' when the index or the product is missing."""

    f = _SPLIT.split(base)
    if len(f) < 5 or not DB.exists():
        return ""
    with _connect() as db:
        row = db.execute("SELECT title FROM products WHERE part = ? AND vendor = ? AND product = ? LIMIT 1",
                         (f[2], f[3], f[4])).fetchone()
    return row[0] if row else ""

def candidates(name: str, version: str = "", limit: int = 5) -> list[dict]:

    """Every plausible NVD product for a software name, to check them all rather than guess one.

    Uses the most literal name variant that finds products containing all its words ('FileZilla
    Server' before 'filezilla', 'glib2' before 'glib'). Each candidate gets `primary`:
      primary   - the top match; a product whose vendor plus product make up the query ('Apache Solr'
                  is apache:solr); and a product named exactly like the query whose vendor appears
                  in it too, or that NVD lists versions of on the given version's release line ('git'
                  is git:git, 'jre' 1.5 is also sun:jre, but 'git' 2.50 isn't jenkins:git, the
                  Jenkins Git plugin): their CVEs are matched by version range even when NVD doesn't
                  list this exact version
      secondary - only count if NVD's dictionary has this exact version (keeps unrelated namesakes
                  with other version schemes from matching by range)
    Renamed (deprecated) products bring their replacement along."""

    for variant, drop_noise in _name_variants(name):
        res = [r for r in search(variant, version, limit=25, drop_noise=drop_noise) if r["all_words"]]
        if not res:
            continue

        # Up to `limit` products in score order; beyond that only products named exactly like the
        # query are still added. A replacement takes its deprecated product's primary flag. At most
        # limit + 3 candidates are returned.

        slug = "_".join(_tokens(variant, drop_noise))
        query_words = set(_tokens(variant, drop_noise))
        out, seen = [], set()
        for i, r in enumerate(res):
            product_named = r["product"].replace("-", "_").lower() == slug
            vendor_product_named = "_".join(_tokens(f"{r['vendor']} {r['product']}", drop_noise)) == slug
            if len(out) >= limit and not (product_named or vendor_product_named):
                continue
            primary = i == 0 or vendor_product_named or (product_named and (
                bool(set(_tokens(_words(r["vendor"]))) & query_words) or has_release_line(r["cpe"], version)))
            for cpe in [r["cpe"]] + ([r["replaced_by"]] if r["replaced_by"] else []):
                if cpe not in seen:
                    seen.add(cpe)
                    out.append({**r, "cpe": cpe, "primary": primary, "via_search": variant})
        return out[:limit + 3]
    return []
