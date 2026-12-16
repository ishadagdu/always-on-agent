"""One collection + triage cycle, and the always-on loop that repeats it."""
from __future__ import annotations

import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone

from . import cluster, collector, config, db, enrich, models, triage
from .sources import TIER_WEIGHT, load_sources

log = logging.getLogger("cti.agent")
_cycle_lock = threading.Lock()

state = {"running": False, "next_run": None, "last_run": None, "phase": "idle"}


# ------------------------------------------------------------------ collection
def _fetch_one(src, feed):
    started = db.now_iso()
    try:
        items = collector.fetch_feed(feed, src.name, src.tier)
        return src, feed, items, None, started
    except Exception as exc:
        return src, feed, [], f"{type(exc).__name__}: {exc}"[:300], started


def collect(errors: list[str]) -> list[collector.Item]:
    sources = load_sources()
    jobs = [(s, f) for s in sources for f in s.feeds]
    # Back off from feeds that keep failing: after 3 failures in a row, retry every 30 minutes
    # instead of every sweep (polite to the site, and keeps 5-minute sweeps fast).
    with db.connect() as conn:
        cooling = {
            r["feed"] for r in conn.execute(
                "SELECT feed, last_attempt FROM source_health WHERE consecutive_failures >= 3 AND last_attempt >= ?",
                ((datetime.now(timezone.utc) - timedelta(seconds=config.FAILING_FEED_RETRY_SECONDS)).isoformat(),),
            )
        }
    if cooling:
        log.info("skipping %d failing feed(s) this sweep: %s", len(cooling), ", ".join(sorted(cooling)))
    jobs = [j for j in jobs if j[1] not in cooling]
    items: list[collector.Item] = []
    # KEV first and alone: its catalog feeds enrichment of every other item.
    jobs.sort(key=lambda j: not j[1].startswith("kev:"))
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(_fetch_one, s, f) for s, f in jobs]
        for fut in as_completed(futures):
            src, feed, got, err, started = fut.result()
            with db.connect() as conn:
                conn.execute(
                    """INSERT INTO source_health(feed, source, last_attempt, last_ok, last_error, last_items, consecutive_failures)
                       VALUES (?,?,?,?,?,?,?)
                       ON CONFLICT(feed) DO UPDATE SET source=excluded.source, last_attempt=excluded.last_attempt,
                         last_ok=COALESCE(excluded.last_ok, source_health.last_ok), last_error=excluded.last_error,
                         last_items=excluded.last_items,
                         consecutive_failures=CASE WHEN excluded.last_error IS NULL THEN 0
                                                   ELSE source_health.consecutive_failures + 1 END""",
                    (feed, src.name, started, None if err else started, err, len(got), 0 if not err else 1),
                )
            if err:
                errors.append(f"{src.name}: {err}")
                log.warning("feed failed %s (%s): %s", src.name, feed, err)
            else:
                log.info("feed ok %-28s %4d items  %s", src.name, len(got), feed)
            items.extend(got)
    return items


# ------------------------------------------------------------------ ingestion
def ingest(items: list[collector.Item]) -> tuple[int, int, int, set[str]]:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=config.LOOKBACK_DAYS)
    fresh = [i for i in items if i.published >= cutoff and i.published <= now + timedelta(hours=6)]
    fresh.sort(key=lambda i: (i.published, -TIER_WEIGHT.get(i.tier, 0)))

    new_articles = new_incidents = 0
    touched: set[str] = set()
    with db.connect() as conn:
        known = {r[0] for r in conn.execute("SELECT id FROM articles")}
        clus = cluster.Clusterer(conn, now)
        clus.prime(i for i in fresh if i.id not in known)
        new_counts: dict[str, int] = {}
        for it in fresh:
            if it.id in known or cluster.NOISE_TITLE.search(it.title):
                continue
            known.add(it.id)
            text = f"{it.title}\n{it.content}"
            cves = [it.extra["cve"]] if it.kind == "kev" else enrich.extract_cves(text)
            iocs = {} if it.kind == "kev" else enrich.extract_iocs(it.content)
            techniques = enrich.extract_techniques(text)
            inc_id, created = clus.assign(it.title, cves, it.published, it.kind)
            conn.execute(
                """INSERT INTO articles(id, source, tier, url, title, summary, content, published, fetched,
                     incident_id, cves, iocs, techniques, kind) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (it.id, it.source, it.tier, it.url, it.title, it.summary, it.content,
                 it.published.isoformat(), db.now_iso(), inc_id, db.dumps(cves), db.dumps(iocs),
                 db.dumps(techniques), it.kind),
            )
            pub = it.published.isoformat()
            if created:
                new_incidents += 1
                conn.execute(
                    "INSERT INTO incidents(id, title, first_seen, last_seen, needs_triage) VALUES (?,?,?,?,1)",
                    (inc_id, it.title, pub, pub),
                )
            else:
                conn.execute(
                    """UPDATE incidents SET last_seen=MAX(last_seen, ?), needs_triage=1,
                       status=CASE WHEN status='closed' THEN 'new' ELSE status END WHERE id=?""",
                    (pub, inc_id),
                )
            new_articles += 1
            touched.add(inc_id)
            new_counts[inc_id] = new_counts.get(inc_id, 0) + 1

        # Roll up per-incident aggregates.
        for inc_id in touched:
            rows = conn.execute("SELECT source, tier, cves FROM articles WHERE incident_id=?", (inc_id,)).fetchall()
            cves = sorted({c for r in rows for c in db.loads(r["cves"], [])})
            srcs = sorted({r["source"] for r in rows})
            conn.execute(
                "UPDATE incidents SET cves=?, sources=?, article_count=? WHERE id=?",
                (db.dumps(cves), db.dumps(srcs), len(rows), inc_id),
            )
    updated = len(touched) - new_incidents
    all_cves: set[str] = set()
    with db.connect() as conn:
        for r in conn.execute("SELECT cves FROM incidents WHERE needs_triage=1"):
            all_cves.update(db.loads(r["cves"], []))
    return new_articles, new_incidents, updated, all_cves


# ------------------------------------------------------------------ triage
def build_context(conn, inc_id: str) -> dict:
    arts = [dict(r) for r in conn.execute(
        "SELECT * FROM articles WHERE incident_id=? ORDER BY published", (inc_id,)
    )]
    arts.sort(key=lambda a: (-TIER_WEIGHT.get(a["tier"], 0), -len(a["content"] or "")))
    cves = sorted({c for a in arts for c in db.loads(a["cves"], [])})
    techniques = sorted({t for a in arts for t in db.loads(a["techniques"], [])})
    iocs = enrich.merge_iocs(db.loads(a["iocs"], {}) for a in arts)
    first = min(arts, key=lambda a: a["published"])
    # Prefer a reporting headline over the KEV catalog template for the incident name.
    news = [a for a in arts if a["kind"] != "kev"]
    headline = min(news, key=lambda a: a["published"])["title"] if news else _kev_title(first)
    lead = next((a for a in sorted(news, key=lambda a: -TIER_WEIGHT.get(a["tier"], 0)) if a["summary"] or a["content"]), None)
    if lead:
        body = re.sub(r"\s+", " ", lead["summary"] or lead["content"] or "").strip()
        body = re.sub(r"^(View CSAF\s*)?(Summary\s*)?", "", body, flags=re.I)
        summary = body if len(body) <= 600 else body[:600].rsplit(" ", 1)[0] + "…"
    else:
        summary = (first["summary"] or "").strip()
    return {
        "id": inc_id,
        "title": headline,
        "lead": summary,
        "text": "\n\n".join(f"{a['title']}\n{a['content'] or a['summary'] or ''}"[:6000] for a in arts[:8]),
        "articles": arts,
        "sources": [{"name": a["source"], "tier": a["tier"]} for a in arts],
        "cve_intel": enrich.cve_intel(cves),
        "iocs": iocs,
        "techniques": techniques,
    }


def _kev_title(art: dict) -> str:
    """'CISA adds CVE-X to KEV: Vendor Product - Name' -> 'Name (CVE-X) exploited, added to CISA KEV'."""
    t = art["title"]
    if " - " in t and "to KEV:" in t:
        cve = (db.loads(art["cves"], []) or [""])[0]
        return f"{t.split(' - ', 1)[1]} ({cve}) exploited, added to CISA KEV"
    return t


def _save(inc_id: str, assessment: dict, ctx: dict, engine: str, expect_articles: int | None = None) -> bool:
    """Store an assessment. With expect_articles, only if no new article arrived meanwhile
    (a stale Claude answer must not overwrite a newer picture; the incident is simply re-queued)."""
    assessment = triage.reconcile(assessment, ctx)
    score = triage.score_for(assessment, ctx)
    assessment["iocs"] = ctx["iocs"]
    assessment["cve_intel"] = ctx["cve_intel"]
    with db.connect() as conn:
        cur = conn.execute(
            """UPDATE incidents SET title=?, triage=?, triage_engine=?, triaged_at=?, severity=?, priority=?,
               score=?, category=?, relevant=?, needs_triage=0
               WHERE id=? AND (? IS NULL OR article_count=?)""",
            (assessment["title"][:200], db.dumps(assessment), engine, db.now_iso(), assessment["severity"],
             assessment["priority"], score, assessment["category"],
             1 if assessment.get("is_security_relevant", True) else 0, inc_id, expect_articles, expect_articles),
        )
        return cur.rowcount > 0


def run_triage(errors: list[str], log_lines: list[str]) -> tuple[int, int]:
    """Rules-based triage for every new or changed incident, then wake the Claude worker."""
    with db.connect() as conn:
        pending = [r["id"] for r in conn.execute("SELECT id FROM incidents WHERE needs_triage=1")]
        contexts = {i: build_context(conn, i) for i in pending}
    for inc_id, ctx in contexts.items():
        _save(inc_id, triage.heuristic_triage(ctx), ctx, "heuristic")
    claude_wake.set()
    return 0, len(pending)


# ------------------------------------------------------------------ Claude worker
# Runs beside the sweep so 5-minute collection never waits on long, high-effort model calls.
claude_wake = threading.Event()
claude = {"enabled": False, "model": None, "effort": config.CLAUDE_EFFORT, "busy": False, "in_flight": 0,
          "queued": 0, "done": 0, "failed": 0, "paused": None, "last_done": None}
_retry_after: dict[str, float] = {}          # incident -> time before which a failed one isn't retried


def _claude_queue(limit: int) -> tuple[list[tuple[str, int]], int]:
    horizon = (datetime.now(timezone.utc) - timedelta(days=config.LOOKBACK_DAYS)).isoformat()
    now = time.time()
    with db.connect() as conn:
        rows = conn.execute(
            """SELECT id, article_count FROM incidents WHERE triage_engine='heuristic' AND relevant=1
               AND needs_triage=0 AND last_seen>=? ORDER BY score DESC""", (horizon,)).fetchall()
    ready = [(r["id"], r["article_count"]) for r in rows if _retry_after.get(r["id"], 0) <= now]
    return ready[:limit], len(rows)


def claude_pass() -> int:
    """Assess one batch with Claude. Returns how many were stored; 0 means stop for now."""
    batch, total = _claude_queue(config.MAX_LLM_TRIAGE_PER_CYCLE)
    claude["queued"] = total
    if not batch:
        return 0
    try:
        engine = triage.ClaudeTriage()
    except triage.LLMUnavailable as exc:
        claude["paused"] = str(exc)[:300]
        return 0
    stop = threading.Event()
    problem: list[triage.LLMUnavailable] = []

    def work(item):
        inc_id, n_articles = item
        if stop.is_set():
            return None
        with db.connect() as conn:
            ctx = build_context(conn, inc_id)
        claude["in_flight"] += 1
        try:
            out = engine.assess(ctx)
        except triage.LLMUnavailable as exc:
            stop.set()
            problem.append(exc)
            return None
        except Exception as exc:
            claude["failed"] += 1
            _retry_after[inc_id] = time.time() + 3600
            log.warning("Claude triage of %s failed: %s", inc_id, exc)
            return None
        finally:
            claude["in_flight"] -= 1
        out["_score"] = triage.heuristic_triage(ctx)["_score"]
        if _save(inc_id, out, ctx, "claude", expect_articles=n_articles):
            claude["done"] += 1
            claude["last_done"] = db.now_iso()
            return inc_id
        return None

    stored = 0
    claude["busy"] = True
    try:
        with ThreadPoolExecutor(max_workers=config.LLM_WORKERS) as pool:
            for fut in as_completed([pool.submit(work, i) for i in batch]):
                stored += 1 if fut.result() else 0
    finally:
        claude["busy"] = False
    if problem:
        exc = problem[0]
        if isinstance(exc, triage.ModelUnavailable) and exc.model:
            nxt = models.mark_unusable(exc.model, str(exc))
            if nxt:
                claude["model"] = nxt.id
                return max(stored, 1)            # try again straight away on the next model
        claude["paused"] = str(exc)[:300]
        log.warning("Claude triage paused: %s", exc)
        return 0
    claude["paused"] = None
    claude["queued"] = _claude_queue(0)[1]
    # Keep going while work is getting done; stop if a whole batch failed.
    return stored


def claude_worker(stop: threading.Event | None = None) -> None:
    stop = stop or threading.Event()
    claude.update(enabled=True, model=getattr(models.current(), "id", None))
    while not stop.is_set():
        claude_wake.wait(timeout=300)            # woken by each sweep; also retries every 5 min
        claude_wake.clear()
        try:
            while not stop.is_set() and claude_pass() > 0:
                pass
        except Exception:
            log.exception("Claude worker pass failed")


def drain_claude() -> int:
    """Synchronous version for one-shot runs."""
    claude.update(enabled=True, model=getattr(models.current(), "id", None))
    total = 0
    while (n := claude_pass()) > 0:
        total += n
    return total


# ------------------------------------------------------------------ cycle
def run_cycle() -> dict:
    if not _cycle_lock.acquire(blocking=False):
        return {"status": "busy"}
    state["running"] = True
    errors: list[str] = []
    log_lines: list[str] = []
    db.init()
    with db.connect() as conn:
        run_id = conn.execute(
            "INSERT INTO runs(started, status) VALUES (?, 'running')", (db.now_iso(),)
        ).lastrowid
    result = {"status": "failed"}
    try:
        t0 = time.time()
        state["phase"] = "collecting feeds"
        items = collect(errors)
        state["phase"] = "clustering"
        new_a, new_i, upd_i, cves = ingest(items)
        log_lines.append(f"{len(items)} items fetched, {new_a} new articles, {new_i} new incidents, {upd_i} updated")
        state["phase"] = f"enriching {len(cves)} CVEs"
        enrich.enrich_cves(cves)
        state["phase"] = "triaging"
        llm, heur = run_triage(errors, log_lines)
        log_lines.append(f"rules triage on {heur} new or changed incident(s); queued for Claude; {time.time() - t0:.0f}s")
        status = "ok" if not errors else "partial"
        result = {"status": status, "new_articles": new_a, "new_incidents": new_i, "updated_incidents": upd_i,
                  "llm_triaged": llm, "heuristic_triaged": heur, "errors": errors}
    except Exception as exc:
        log.exception("cycle failed")
        errors.append(f"cycle: {type(exc).__name__}: {exc}")
        result = {"status": "failed", "errors": errors}
    finally:
        with db.connect() as conn:
            conn.execute(
                """UPDATE runs SET finished=?, status=?, new_articles=?, new_incidents=?, updated_incidents=?,
                   llm_triaged=?, heuristic_triaged=?, errors=?, log=? WHERE id=?""",
                (db.now_iso(), result["status"], result.get("new_articles", 0), result.get("new_incidents", 0),
                 result.get("updated_incidents", 0), result.get("llm_triaged", 0),
                 result.get("heuristic_triaged", 0), db.dumps(errors), "\n".join(log_lines), run_id),
            )
        for line in log_lines:
            log.info(line)
        state.update(running=False, phase="idle", last_run=db.now_iso())
        _cycle_lock.release()
    return result


def loop(interval: int | None = None, stop: threading.Event | None = None) -> None:
    """Run a cycle now, then every `interval` seconds until `stop` is set."""
    interval = interval or config.INTERVAL_SECONDS
    stop = stop or threading.Event()
    while not stop.is_set():
        run_cycle()
        state["next_run"] = (datetime.now(timezone.utc) + timedelta(seconds=interval)).replace(microsecond=0).isoformat()
        log.info("next cycle at %s", state["next_run"])
        stop.wait(interval)
