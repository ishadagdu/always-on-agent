"""SQLite persistence. One connection per call site; WAL mode so the web server can
read while the collector writes."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS articles (
    id          TEXT PRIMARY KEY,           -- sha1 of canonical URL
    source      TEXT NOT NULL,
    tier        TEXT NOT NULL,
    url         TEXT NOT NULL,
    title       TEXT NOT NULL,
    summary     TEXT,
    content     TEXT,
    published   TEXT NOT NULL,              -- ISO-8601 UTC
    fetched     TEXT NOT NULL,
    incident_id TEXT,
    cves        TEXT DEFAULT '[]',
    iocs        TEXT DEFAULT '{}',
    techniques  TEXT DEFAULT '[]',
    kind        TEXT DEFAULT 'article'      -- article | kev
);
CREATE INDEX IF NOT EXISTS idx_articles_incident ON articles(incident_id);
CREATE INDEX IF NOT EXISTS idx_articles_published ON articles(published);

CREATE TABLE IF NOT EXISTS incidents (
    id            TEXT PRIMARY KEY,
    title         TEXT NOT NULL,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'new',   -- new | investigating | mitigated | closed
    needs_triage  INTEGER NOT NULL DEFAULT 1,
    triage        TEXT,                          -- JSON
    triage_engine TEXT,                          -- claude | heuristic
    triaged_at    TEXT,
    severity      TEXT,
    priority      TEXT,
    score         REAL DEFAULT 0,
    category      TEXT,
    relevant      INTEGER DEFAULT 1,
    cves          TEXT DEFAULT '[]',
    sources       TEXT DEFAULT '[]',
    article_count INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen);

CREATE TABLE IF NOT EXISTS cve_intel (
    cve            TEXT PRIMARY KEY,
    cvss           REAL,
    cvss_vector    TEXT,
    cvss_severity  TEXT,
    description    TEXT,
    cwe            TEXT,
    epss           REAL,
    epss_pct       REAL,
    kev            INTEGER DEFAULT 0,
    kev_vendor     TEXT,
    kev_product    TEXT,
    kev_name       TEXT,
    kev_added      TEXT,
    kev_due        TEXT,
    kev_ransomware TEXT,
    kev_action     TEXT,
    nvd_checked    TEXT,
    epss_checked   TEXT
);

CREATE TABLE IF NOT EXISTS runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    started       TEXT NOT NULL,
    finished      TEXT,
    status        TEXT NOT NULL,               -- running | ok | partial | failed
    new_articles  INTEGER DEFAULT 0,
    new_incidents INTEGER DEFAULT 0,
    updated_incidents INTEGER DEFAULT 0,
    llm_triaged   INTEGER DEFAULT 0,
    heuristic_triaged INTEGER DEFAULT 0,
    errors        TEXT DEFAULT '[]',
    log           TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS source_health (
    feed          TEXT PRIMARY KEY,
    source        TEXT NOT NULL,
    last_attempt  TEXT,
    last_ok       TEXT,
    last_error    TEXT,
    last_items    INTEGER DEFAULT 0,
    last_new      INTEGER DEFAULT 0,
    consecutive_failures INTEGER DEFAULT 0
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@contextmanager
def connect():
    conn = sqlite3.connect(config.DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init() -> None:
    with connect() as c:
        c.executescript(SCHEMA)


def loads(value, default):
    if value in (None, ""):
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def dumps(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)
