"""Feed collection: RSS 2.0 / Atom / RDF parsing, CISA KEV JSON, feed auto-discovery,
and best-effort full-text retrieval for triage.

Feed XML comes from the internet, so it is parsed with defusedxml (no entity
expansion, no external DTDs).
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup
from defusedxml import ElementTree as SafeET

from . import config

log = logging.getLogger("cti.collector")

_session = requests.Session()
_session.headers.update(
    {
        "User-Agent": config.USER_AGENT,
        "Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/html;q=0.8, */*;q=0.5",
        "Accept-Language": "en-US,en;q=0.9",
    }
)

MAX_CONTENT_CHARS = 30_000


@dataclass
class Item:
    source: str
    tier: str
    url: str
    title: str
    summary: str
    content: str
    published: datetime
    kind: str = "article"
    extra: dict = field(default_factory=dict)

    @property
    def id(self) -> str:
        return hashlib.sha1(canonical_url(self.url).encode()).hexdigest()


class FeedError(Exception):
    pass


def canonical_url(url: str) -> str:
    parts = urlsplit(url.strip())
    # Drop tracking query strings and fragments; keep path-significant queries.
    query = "&".join(
        q for q in parts.query.split("&") if q and not q.lower().startswith(("utm_", "fbclid", "gclid"))
    )
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path.rstrip("/"), query, ""))


def html_to_text(html: str) -> str:
    if not html:
        return ""
    if "<" not in html:
        return re.sub(r"\s+", " ", html).strip()
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript", "iframe", "svg"]):
        tag.decompose()
    text = soup.get_text("\n")
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n\n", text)
    return text.strip()


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    value = value.strip()
    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        dt = None
    if dt is None:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            m = re.match(r"(\d{4}-\d{2}-\d{2})", value)
            if not m:
                return None
            dt = datetime.fromisoformat(m.group(1))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower() if "}" in tag else tag.lower().split(":")[-1]


def _child_text(el, *names: str) -> str:
    for child in el:
        if _local(child.tag) in names:
            if child.text and child.text.strip():
                return child.text.strip()
            if _local(child.tag) == "link" and child.get("href"):
                return child.get("href")
    return ""


def _atom_link(entry) -> str:
    best = ""
    for child in entry:
        if _local(child.tag) == "link":
            rel = child.get("rel", "alternate")
            href = child.get("href") or (child.text or "").strip()
            if rel == "alternate" and href:
                return href
            best = best or href
    return best


class NotModified(Exception):
    """The server answered 304: nothing changed since the last fetch."""


# Conditional-GET validators per URL, so 5-minute polling mostly costs a 304.
_validators: dict[str, tuple[str | None, str | None]] = {}
_discovered: dict[str, str] = {}


def http_get(url: str, timeout: int | None = None, conditional: bool = False) -> requests.Response:
    headers = {}
    if conditional and url in _validators:
        etag, modified = _validators[url]
        if etag:
            headers["If-None-Match"] = etag
        if modified:
            headers["If-Modified-Since"] = modified
    resp = _session.get(url, timeout=timeout or config.HTTP_TIMEOUT, headers=headers)
    if resp.status_code == 304:
        raise NotModified()
    if resp.status_code >= 400:
        raise FeedError(f"HTTP {resp.status_code}")
    if conditional:
        _validators[url] = (resp.headers.get("ETag"), resp.headers.get("Last-Modified"))
    return resp


def parse_feed(xml_bytes: bytes, source: str, tier: str) -> list[Item]:
    try:
        root = SafeET.fromstring(xml_bytes)
    except Exception as exc:  # defusedxml raises several types
        raise FeedError(f"unparseable feed: {exc}") from exc

    items: list[Item] = []
    entries = [el for el in root.iter() if _local(el.tag) in ("item", "entry")]
    for el in entries:
        title = html_to_text(_child_text(el, "title"))
        link = _atom_link(el) if _local(el.tag) == "entry" else _child_text(el, "link", "guid")
        if not title or not link:
            continue
        summary_html = _child_text(el, "description", "summary")
        content_html = _child_text(el, "encoded", "content") or summary_html
        published = _parse_date(
            _child_text(el, "pubdate", "published", "updated", "date", "issued", "modified")
        )
        items.append(
            Item(
                source=source,
                tier=tier,
                url=link.strip(),
                title=title[:500],
                summary=html_to_text(summary_html)[:2000],
                content=html_to_text(content_html)[:MAX_CONTENT_CHARS],
                published=published or datetime.now(timezone.utc),
            )
        )
    return items


def discover_feed(homepage: str) -> str:
    resp = http_get(homepage)
    soup = BeautifulSoup(resp.text, "html.parser")
    for link in soup.find_all("link", rel=lambda r: r and "alternate" in r):
        if "rss" in (link.get("type") or "") or "atom" in (link.get("type") or ""):
            return urljoin(homepage, link.get("href"))
    raise FeedError("no RSS/Atom feed advertised on homepage")


def fetch_feed(feed: str, source: str, tier: str) -> list[Item]:
    if feed.startswith("kev:"):
        return fetch_kev(feed[4:], source, tier)
    if feed.startswith("discover:"):
        home = feed[len("discover:"):]
        if home not in _discovered:
            _discovered[home] = discover_feed(home)
        feed = _discovered[home]
    try:
        resp = http_get(feed, conditional=True)
    except NotModified:
        return []        # unchanged since the last sweep; its items are already stored
    return parse_feed(resp.content, source, tier)


# ---------------------------------------------------------------- CISA KEV
_kev_cache: dict[str, dict] = {}


def kev_catalog() -> dict[str, dict]:
    """CVE -> KEV record, from the most recent fetch this process made."""
    return _kev_cache


def fetch_kev(url: str, source: str, tier: str) -> list[Item]:
    try:
        data = http_get(url, timeout=60, conditional=bool(_kev_cache)).json()
    except NotModified:
        return []        # catalog unchanged; _kev_cache still holds it
    vulns = data.get("vulnerabilities", [])
    _kev_cache.clear()
    for v in vulns:
        _kev_cache[v["cveID"].upper()] = v

    cutoff = datetime.now(timezone.utc) - timedelta(days=config.KEV_LOOKBACK_DAYS)
    items = []
    for v in vulns:
        added = _parse_date(v.get("dateAdded"))
        if not added or added < cutoff:
            continue
        cve = v["cveID"].upper()
        ransomware = v.get("knownRansomwareCampaignUse", "Unknown")
        body = (
            f"{cve} - {v.get('vulnerabilityName', '')}\n"
            f"Vendor/Product: {v.get('vendorProject', '')} {v.get('product', '')}\n"
            f"Added to CISA KEV: {v.get('dateAdded')}  Federal due date: {v.get('dueDate')}\n"
            f"Known ransomware campaign use: {ransomware}\n"
            f"Description: {v.get('shortDescription', '')}\n"
            f"Required action: {v.get('requiredAction', '')}\n"
            f"Notes: {v.get('notes', '')}"
        )
        items.append(
            Item(
                source=f"{source} KEV",
                tier=tier,
                url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                title=f"CISA adds {cve} to KEV: {v.get('vendorProject', '')} {v.get('product', '')} - {v.get('vulnerabilityName', '')}",
                summary=v.get("shortDescription", ""),
                content=body,
                published=added,
                kind="kev",
                extra={"cve": cve},
            )
        )
    return items


# ---------------------------------------------------------------- full text
def fetch_article_text(url: str, limit: int = 15_000) -> str:
    """Best-effort article body for triage when the feed only carries a teaser."""
    try:
        resp = http_get(url, timeout=20)
    except Exception as exc:  # network errors, 403s: triage proceeds on the feed text
        log.debug("full-text fetch failed for %s: %s", url, exc)
        return ""
    if "html" not in resp.headers.get("content-type", ""):
        return ""
    soup = BeautifulSoup(resp.text, "html.parser")
    for tag in soup(["script", "style", "noscript", "nav", "header", "footer", "aside", "form", "svg", "iframe"]):
        tag.decompose()
    node = soup.find("article") or soup.find("main") or soup.body
    if node is None:
        return ""
    text = re.sub(r"\n\s*\n+", "\n\n", node.get_text("\n"))
    return re.sub(r"[ \t]+", " ", text).strip()[:limit]
