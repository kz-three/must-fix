"""Guessing what a misspelt or misspaced software name means, from the words of NVD's product names: a
typo corrected ('Log4jj' -> 'log4j'), two words joined ('Open SSH' -> 'openssh') or a word split in two
('GoogleChrome' -> 'google chrome'). Each guess is the name's words, in lower case, with the changed
word or words in place; checks.resolve_product decides which guess to use, and products.py, which owns
the NVD product index, calls these functions with a connection to it.

The guesses work on two tables of the index, which build fills while the index is being built:
  words         every word of the products' titles, vendors and products, with how many products use it
  word_deletes  for each word of 4 letters or more that isn't a number, the forms of its first PREFIX
                letters with letters deleted (see build), to find the words near a misspelt one

A word is a run of lower-case letters and digits, the text lower-cased first, so anything else
(spaces, underscores, backslashes, hyphens, dots) separates words: the words products.py's search
uses. A word NVD knows is one in the words table.

Python 3.10+ standard library only.
"""

from __future__ import annotations

import re
import sqlite3
from itertools import combinations

# The typo correction is SymSpell's symmetric-delete method: two words at most n edits apart (a letter
# missing, extra or wrong, or two neighbouring letters swapped) share a form with at most n letters
# deleted from each, so the words near a misspelt one are found by looking up its deleted forms. Only
# a word's first PREFIX letters are used, which keeps the table small; a candidate's distance is then
# measured on the whole word. A word of CORRECT_MIN letters or more that NVD doesn't know is corrected,
# by at most two edits when it has LONG letters or more and one otherwise. The words in word_deletes
# are those a correction can reach: 4 letters or more, with two letters deleted from those of 6 or
# more. A split cuts a word of SPLIT_MIN letters or more into two of at least SPLIT_PART.

PREFIX = 7
CORRECT_MIN = 5
LONG = 8
SPLIT_MIN = 6
SPLIT_PART = 3

def _words(text: str) -> list[str]:

    """The words of a name or title (see the module docstring)."""

    return re.findall(r"[a-z0-9]+", text.lower())

def _forms(word: str, deletes: int) -> set[str]:

    """The word's first PREFIX letters, and every form of them with up to `deletes` letters deleted."""

    p = word[:PREFIX]
    return {"".join(c for i, c in enumerate(p) if i not in gone)
            for n in range(deletes + 1) for gone in combinations(range(len(p)), n)}

def build(db: sqlite3.Connection) -> None:

    """Fill the words and word_deletes tables in the index being built, an open connection whose
    products table is complete. word_deletes holds each deleted form with its word, indexed by the form
    (its primary key)."""

    counts: dict[str, int] = {}
    for title, vendor, product in db.execute("SELECT title, vendor, product FROM products"):
        for w in set(_words(f"{title} {vendor} {product}")):
            counts[w] = counts.get(w, 0) + 1

    db.executescript("""
        CREATE TABLE words (word TEXT PRIMARY KEY, products INTEGER) WITHOUT ROWID;
        CREATE TABLE word_deletes (form TEXT, word TEXT, PRIMARY KEY (form, word)) WITHOUT ROWID;
    """)
    db.executemany("INSERT INTO words VALUES (?, ?)", counts.items())
    db.executemany("INSERT INTO word_deletes VALUES (?, ?)",
                   ((form, w) for w in counts if len(w) >= 4 and not w.isdigit()
                    for form in _forms(w, 2 if len(w) >= 6 else 1)))

def _uses(db: sqlite3.Connection, words: list[str]) -> dict[str, int]:

    """How many products use each of these words, for those NVD knows."""

    marks = ",".join("?" * len(words))
    return dict(db.execute(f"SELECT word, products FROM words WHERE word IN ({marks})", words).fetchall())

def _distance(a: str, b: str) -> int:

    """The optimal string alignment distance between two words: the edits needed to turn one into the
    other, a swap of two neighbouring letters counting as one edit."""

    before, prev = [], list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] != b[j - 1]))
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], before[j - 2] + 1)
        before, prev = prev, cur
    return prev[-1]

def _nearest(db: sqlite3.Connection, word: str, limit: int) -> str | None:

    """The word NVD knows that is nearest to this one, at most `limit` edits away: the fewest edits,
    then the word the most products use, then the alphabetically first. None when there's none."""

    # The candidates are the words that share a deleted form with this word's first PREFIX letters.

    forms = sorted(_forms(word, limit))
    marks = ",".join("?" * len(forms))
    found = db.execute(f"SELECT DISTINCT d.word, w.products FROM word_deletes d JOIN words w ON w.word = d.word "
                       f"WHERE d.form IN ({marks})", forms).fetchall()

    best = None
    for cand, n in found:
        if abs(len(cand) - len(word)) > limit:
            continue
        d = _distance(word, cand)
        if d <= limit and (best is None or (d, -n, cand) < best):
            best = (d, -n, cand)
    return best[2] if best else None

def correct(db: sqlite3.Connection, name: str) -> str | None:

    """The name with each word of CORRECT_MIN letters or more that NVD doesn't know and that has a
    letter replaced by the nearest word NVD knows (_nearest; two edits away at most for a word of LONG
    letters or more, one for a shorter one), or None when no word changed. A word with no known word
    within reach stays as written."""

    words, changed = _words(name), False
    known = _uses(db, words)
    for i, w in enumerate(words):
        if len(w) < CORRECT_MIN or w in known or not re.search(r"[a-z]", w):
            continue
        near = _nearest(db, w, 2 if len(w) >= LONG else 1)
        if near:
            words[i], changed = near, True
    return " ".join(words) if changed else None

def join(db: sqlite3.Connection, name: str) -> str | None:

    """The name with two neighbouring words joined into a word NVD knows that isn't a number, or None.
    When several pairs qualify, the joined word the most products use wins, then the first."""

    words = _words(name)
    pairs = [words[i] + words[i + 1] for i in range(len(words) - 1)]
    known = _uses(db, pairs)
    best = None
    for i, j in enumerate(pairs):
        if j in known and not j.isdigit() and (best is None or known[j] > known[pairs[best]]):
            best = i
    if best is None:
        return None
    return " ".join(words[:best] + [pairs[best]] + words[best + 2:])

def split(db: sqlite3.Connection, name: str) -> str | None:

    """The name with each word of SPLIT_MIN letters or more that NVD doesn't know and that has a letter
    split into two words NVD knows, each of SPLIT_PART letters or more and not a number, or None when no
    word could be. Of the possible cuts, the one whose rarer half the most products use wins (on a tie,
    the one with the alphabetically last first half)."""

    words, changed = _words(name), False
    known = _uses(db, words)
    for i, w in enumerate(words):
        if len(w) < SPLIT_MIN or w in known or not re.search(r"[a-z]", w):
            continue
        halves = [(w[:k], w[k:]) for k in range(SPLIT_PART, len(w) - SPLIT_PART + 1)]
        uses = _uses(db, [h for pair in halves for h in pair])
        cuts = [(min(uses[a], uses[b]), a, b) for a, b in halves
                if a in uses and b in uses and not a.isdigit() and not b.isdigit()]
        if cuts:
            _, a, b = max(cuts)
            words[i], changed = f"{a} {b}", True
    return " ".join(words) if changed else None
