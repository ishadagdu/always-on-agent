"""Groups articles about the same event into one incident.

Two articles describe the same incident when either
  * they share a CVE and neither is a multi-CVE roundup (Patch Tuesday, weekly
    recaps), since a roundup sharing one CVE with a story is not the same event; or
  * their titles share enough distinctive terms within a few days of each other.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta

from . import db

ROUNDUP_CVE_THRESHOLD = 6
ROUNDUP_TITLE = re.compile(
    r"weekly recap|week in review|roundup|round-up|patch tuesday|this week in|"
    r"stormcast|newsletter|digest|monthly|threat report|year in review",
    re.I,
)
CVE_WINDOW = timedelta(days=21)
TITLE_WINDOW = timedelta(days=5)

STOP = set(
    """a an the and or of in on for to from by with without at as is are was were be been being this that
    these those it its into over under after before new via how why what who when where which while than
    then out up down off about against between through during more most less least very can could should
    would will may might must not no yes your our their his her they them we you i us he she just also
    report reports reported says said warns warning alert alerts update updates updated details detailed
    analysis blog post part latest week today now still amid across using used use uses targets targeting
    targeted attack attacks attackers hackers hacker threat threats actor actors campaign campaigns
    security cyber cybersecurity vulnerability vulnerabilities flaw flaws bug bugs exploit exploited
    exploiting exploitation critical high severity patch patches patched fixes fixed fix issue issues
    released releases release customers users data systems system million thousands""".split()
)


def is_roundup(title: str, cves: list[str]) -> bool:
    return len(cves) >= ROUNDUP_CVE_THRESHOLD or bool(ROUNDUP_TITLE.search(title or ""))


DATE_WORDS = set(
    """january february march april may june july august september october november december
    jan feb mar apr jun jul aug sep sept oct nov dec monday tuesday wednesday thursday friday
    saturday sunday mon tue tues wed thu thur thurs fri sat sun""".split()
)
ORDINAL = re.compile(r"^\d+(st|nd|rd|th)$")

# Feed items that are pointers to other media rather than reporting.
NOISE_TITLE = re.compile(r"^ISC Stormcast For|\bwebinar\b|\bpodcast episode\b", re.I)


def tokens(title: str) -> set[str]:
    title = re.sub(r"https?://\S+", " ", (title or "").lower())
    words = re.findall(r"[a-z0-9][a-z0-9\-\.]*[a-z0-9]|[a-z0-9]", title)
    return {
        w for w in words
        if len(w) >= 3 and w not in STOP and w not in DATE_WORDS and not w.isdigit() and not ORDINAL.match(w)
    }


def similar(a: set[str], b: set[str], df: dict[str, int] | None = None) -> bool:
    if not a or not b:
        return False
    shared = a & b
    inter = len(shared)
    jaccard = inter / len(a | b)
    overlap = inter / min(len(a), len(b))
    if jaccard >= 0.45 or (inter >= 4 and overlap >= 0.6):
        return True
    # Short headlines: three shared terms are enough when at least two are rare in
    # the recent corpus (product names such as "vcenter", "ftd", "nemesiis").
    if df is not None and inter >= 3 and overlap >= 0.6:
        return sum(1 for t in shared if df.get(t, 0) <= 3) >= 2
    return False


def incident_id(first_title: str, published: datetime) -> str:
    h = hashlib.sha1(first_title.encode()).hexdigest()[:6].upper()
    return f"INC-{published:%Y%m%d}-{h}"


class Clusterer:
    """Holds recent incidents in memory for one ingestion pass."""

    def __init__(self, conn, now: datetime):
        self.conn = conn
        self.incidents: dict[str, dict] = {}
        self.df: dict[str, int] = {}
        horizon = (now - CVE_WINDOW).isoformat()
        for inc in conn.execute("SELECT id, title, last_seen, cves FROM incidents WHERE last_seen >= ?", (horizon,)):
            self.incidents[inc["id"]] = self._blank(datetime.fromisoformat(inc["last_seen"]))
            self.incidents[inc["id"]]["cves"] = set(db.loads(inc["cves"], []))
        for art in conn.execute(
            "SELECT incident_id, title, published, cves, kind FROM articles WHERE incident_id IN "
            f"({','.join('?' * len(self.incidents)) or 'NULL'})",
            tuple(self.incidents),
        ):
            self._count(art["title"], art["kind"])
            self._remember(self.incidents[art["incident_id"]], art["title"], db.loads(art["cves"], []),
                           datetime.fromisoformat(art["published"]), art["kind"])

    def prime(self, items) -> None:
        """Count term frequency over the incoming batch before assigning any of it."""
        for it in items:
            self._count(it.title, it.kind)

    def _count(self, title: str, kind: str) -> None:
        for t in title_tokens(title, kind):
            self.df[t] = self.df.get(t, 0) + 1

    @staticmethod
    def _blank(when: datetime) -> dict:
        return {"cves": set(), "last_seen": when, "roundup": False, "titles": [], "kev_keys": set()}

    @staticmethod
    def _remember(inc: dict, title: str, cves: list[str], published: datetime, kind: str) -> None:
        inc["cves"].update(cves)
        inc["last_seen"] = max(inc["last_seen"], published)
        if kind == "kev":
            key = kev_key(title)
            if key:
                inc["kev_keys"].add((key, published.date()))
        else:
            inc["roundup"] = inc["roundup"] or is_roundup(title, cves)
        inc["titles"].append((title_tokens(title, kind), published, kind == "kev"))

    def assign(self, title: str, cves: list[str], published: datetime, kind: str = "article") -> tuple[str, bool]:
        """Return (incident_id, created)."""
        is_kev = kind == "kev"
        roundup = not is_kev and is_roundup(title, cves)
        toks = title_tokens(title, kind)
        key = kev_key(title) if is_kev else None
        best = None
        for iid, inc in self.incidents.items():
            if not roundup and not inc["roundup"] and cves and inc["cves"] & set(cves):
                if abs(published - inc["last_seen"]) <= CVE_WINDOW:
                    best = iid
                    break
            if key and (key, published.date()) in inc["kev_keys"]:
                best = iid      # several CVEs for one product added to KEV the same day
                break
            # KEV entries are compared with news only (never with each other), and
            # only on their vendor/product terms.
            if any(
                not (is_kev and other_kev) and abs(published - when) <= TITLE_WINDOW and similar(toks, t, self.df)
                for t, when, other_kev in inc["titles"]
            ):
                best = iid
                break
        created = best is None
        if created:
            best = incident_id(title, published)
            self.incidents[best] = self._blank(published)
        self._remember(self.incidents[best], title, cves, published, kind)
        return best, created


def title_tokens(title: str, kind: str) -> set[str]:
    if kind == "kev":
        key = kev_key(title)
        return tokens(key) if key else set()
    return tokens(title)


def kev_key(title: str) -> str | None:
    m = re.search(r"to KEV: (.+?) - ", title or "")
    return m.group(1).strip().lower() if m else None
