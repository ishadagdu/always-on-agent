"""Reads the source list from the `ctisources` file and resolves each source to feeds.

The file is the single source of truth: each numbered line names a source and its
homepage. Known homepages map to verified machine-readable feeds below; any other
homepage is handled by feed auto-discovery (<link rel="alternate">) at fetch time.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from . import config

# Verified feed endpoints keyed by homepage host (+ optional path prefix).
# Several sources publish more than one useful feed.
KNOWN_FEEDS: dict[str, list[str]] = {
    "www.cisa.gov": [
        "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        "kev:https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    ],
    "www.ncsc.gov.uk": ["https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml"],
    "www.ic3.gov": ["https://www.ic3.gov/PSA/RSS", "https://www.ic3.gov/CSA/RSS"],
    "www.cyber.gov.au": [
        "https://www.cyber.gov.au/rss/alerts",
        "https://www.cyber.gov.au/rss/advisories",
    ],
    "cloud.google.com/blog/topics/threat-intelligence": [
        "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v"
    ],
    "unit42.paloaltonetworks.com": ["https://unit42.paloaltonetworks.com/feed/"],
    # huntress.com returns 403 to non-browser clients; their Feedburner mirror works.
    "www.huntress.com": ["https://feeds.feedburner.com/HuntressBlog"],
    "www.microsoft.com/en-us/security/blog": ["https://www.microsoft.com/en-us/security/blog/feed/"],
    "www.crowdstrike.com": ["https://www.crowdstrike.com/en-us/blog/feed"],
    "blog.talosintelligence.com": ["https://blog.talosintelligence.com/rss/"],
    "www.bleepingcomputer.com": ["https://www.bleepingcomputer.com/feed/"],
    "thedfirreport.com": ["https://thedfirreport.com/feed/"],
    "therecord.media": ["https://therecord.media/feed"],
    "thehackernews.com": ["https://feeds.feedburner.com/TheHackersNews"],
    "isc.sans.edu": ["https://isc.sans.edu/rssfeed_full.xml"],
}

# Weight applied to corroboration and severity: government advisories and primary
# research carry more weight than aggregated news.
TIER_WEIGHT = {"Government": 1.0, "Technology providers": 0.9, "News and blogs": 0.7}

_LINE = re.compile(
    r"^\s*(?P<num>\d+)\.\s*(?P<name>[^(]+?)\s*\((?P<url>https?://[^)]+)\)\s*(?:\((?P<region>[^)]+)\))?\s*:?\s*(?P<desc>.*)$"
)


@dataclass
class Source:
    name: str
    homepage: str
    tier: str
    region: str = ""
    description: str = ""
    feeds: list[str] = field(default_factory=list)

    @property
    def weight(self) -> float:
        return TIER_WEIGHT.get(self.tier, 0.7)


def _resolve_feeds(homepage: str) -> list[str]:
    u = urlparse(homepage)
    host_path = (u.netloc + u.path).rstrip("/")
    # Longest matching key wins (host+path before bare host).
    for key in sorted(KNOWN_FEEDS, key=len, reverse=True):
        if host_path.startswith(key):
            return list(KNOWN_FEEDS[key])
    return [f"discover:{homepage}"]


def load_sources(path: Path | None = None) -> list[Source]:
    path = path or config.SOURCES_FILE
    if not path.exists():
        alt = path.with_suffix(".md")
        if alt.exists():
            path = alt
        else:
            raise FileNotFoundError(f"Source list not found: {path}")

    sources: list[Source] = []
    tier = "News and blogs"
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = _LINE.match(line)
        if m:
            sources.append(
                Source(
                    name=m["name"].strip(),
                    homepage=m["url"].strip(),
                    tier=tier,
                    region=(m["region"] or "").strip(),
                    description=m["desc"].strip(),
                    feeds=_resolve_feeds(m["url"].strip()),
                )
            )
        elif not line[0].isdigit():
            tier = line.rstrip(":").strip()   # section heading, e.g. "Government"
    return sources
