"""Runtime configuration. Every value can be overridden with an environment variable."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent          # threat-intel/
REPO_ROOT = ROOT.parent                                 # always-on-agent/
DATA_DIR = Path(os.getenv("CTI_DATA_DIR", ROOT / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.getenv("CTI_DB_PATH", DATA_DIR / "cti.sqlite3"))

# The source list is read from this file on every cycle, so adding a line to it
# adds a source without touching code.
SOURCES_FILE = Path(os.getenv("CTI_SOURCES_FILE", REPO_ROOT / "ctisources"))

# How often the always-on loop sweeps the sources. Feeds are fetched with conditional GETs,
# so an unchanged feed costs one 304 response.
INTERVAL_SECONDS = int(os.getenv("CTI_INTERVAL_SECONDS", "300"))

# A feed that has failed 3 times in a row is retried this often instead of every sweep.
FAILING_FEED_RETRY_SECONDS = int(os.getenv("CTI_FAILING_FEED_RETRY_SECONDS", "1800"))

# Only articles published within this window are ingested (first run backfill and
# for feeds such as CISA's that carry years of history).
LOOKBACK_DAYS = int(os.getenv("CTI_LOOKBACK_DAYS", "5"))

# KEV catalog entries added within this window become incidents of their own.
KEV_LOOKBACK_DAYS = int(os.getenv("CTI_KEV_LOOKBACK_DAYS", "14"))

# Claude (triage and the assistant). "auto" uses every model these credentials can see, best first
# (cti.models ranks them from the Models API). CTI_CLAUDE_MODEL pins one model to try first;
# CTI_CLAUDE_MODELS (comma-separated) puts those models ahead of the automatic ranking.
CLAUDE_MODEL = os.getenv("CTI_CLAUDE_MODEL", "auto")
CLAUDE_MODEL_CANDIDATES = [m.strip() for m in os.getenv("CTI_CLAUDE_MODELS", "").split(",") if m.strip()]
CLAUDE_EFFORT = os.getenv("CTI_CLAUDE_EFFORT", "high")
CLAUDE_MAX_TOKENS = int(os.getenv("CTI_CLAUDE_MAX_TOKENS", "32000"))
# Claude runs in its own worker, apart from the sweep: batch size per pass and parallel requests.
MAX_LLM_TRIAGE_PER_CYCLE = int(os.getenv("CTI_MAX_LLM_TRIAGE", "25"))
LLM_WORKERS = int(os.getenv("CTI_LLM_WORKERS", "4"))
# The assistant: effort for chat answers and the most output per reply.
ASSISTANT_EFFORT = os.getenv("CTI_ASSISTANT_EFFORT", "high")
ASSISTANT_MAX_TOKENS = int(os.getenv("CTI_ASSISTANT_MAX_TOKENS", "16000"))
LLM_ENABLED = os.getenv("CTI_LLM", "auto").lower()      # auto | on | off

# NVD is rate limited to 5 requests / 30 s without a key; a key lifts that to 50.
NVD_API_KEY = os.getenv("NVD_API_KEY", "")
MAX_NVD_LOOKUPS_PER_CYCLE = int(os.getenv("CTI_MAX_NVD_LOOKUPS", "40"))

HTTP_TIMEOUT = int(os.getenv("CTI_HTTP_TIMEOUT", "25"))
USER_AGENT = os.getenv(
    "CTI_USER_AGENT",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36 cti-agent/1.0",
)

HOST = os.getenv("CTI_HOST", "127.0.0.1")
PORT = int(os.getenv("CTI_PORT", "8765"))
