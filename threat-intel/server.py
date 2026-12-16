"""Dashboard + JSON API, with the always-on collection loop on a background thread.

    python server.py                 # serve on http://127.0.0.1:8765, cycle every hour
    python server.py --no-agent      # dashboard only (e.g. agent runs as a scheduled task)
"""
from __future__ import annotations

import argparse
import csv
import io
import logging
import threading
from datetime import datetime, timedelta, timezone

from flask import Flask, Response, abort, jsonify, request, send_from_directory

import json

from cti import agent, assistant, config, credentials, db, models
from cti.sources import load_sources
from cti.triage import CATEGORY_LABEL

app = Flask(__name__, static_folder="static", static_url_path="/static")
SEV_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]
STATUSES = ["new", "investigating", "mitigated", "closed"]


def _require_local_post():
    # A custom header forces a CORS preflight, so other websites open in the
    # browser cannot drive these endpoints on localhost.
    if request.headers.get("X-CTI-Client") != "dashboard":
        abort(403)


@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/api/summary")
def summary():
    days = int(request.args.get("days", 7))
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with db.connect() as c:
        rows = c.execute(
            "SELECT severity, category, status, first_seen, last_seen, relevant, triage_engine, sources "
            "FROM incidents WHERE last_seen >= ? AND triage IS NOT NULL", (since,)
        ).fetchall()
        last_run = c.execute("SELECT * FROM runs WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
        articles_24h = c.execute(
            "SELECT COUNT(*) FROM articles WHERE fetched >= ?",
            ((datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(),),
        ).fetchone()[0]
        kev_recent = c.execute(
            "SELECT COUNT(*) FROM articles WHERE kind='kev' AND published >= ?", (since,)
        ).fetchone()[0]

    relevant = [r for r in rows if r["relevant"]]
    by_sev = {s: 0 for s in SEV_ORDER}
    by_cat: dict[str, int] = {}
    by_source: dict[str, int] = {}
    open_crit_high = 0
    for r in relevant:
        by_sev[r["severity"]] = by_sev.get(r["severity"], 0) + 1
        by_cat[r["category"]] = by_cat.get(r["category"], 0) + 1
        for s in db.loads(r["sources"], []):
            by_source[s] = by_source.get(s, 0) + 1
        if r["severity"] in ("Critical", "High") and r["status"] in ("new", "investigating"):
            open_crit_high += 1

    # Daily timeline of newly seen incidents, split by severity.
    today = datetime.now(timezone.utc).date()
    timeline = []
    for d in range(days - 1, -1, -1):
        day = today - timedelta(days=d)
        counts = {s: 0 for s in SEV_ORDER}
        for r in relevant:
            if r["first_seen"][:10] == day.isoformat():
                counts[r["severity"]] += 1
        timeline.append({"date": day.isoformat(), **counts})

    return jsonify({
        "window_days": days,
        "total": len(relevant),
        "filtered_noise": len(rows) - len(relevant),
        "open_critical_high": open_crit_high,
        "by_severity": by_sev,
        "by_category": sorted(
            ({"category": k, "label": CATEGORY_LABEL.get(k, k), "count": v} for k, v in by_cat.items()),
            key=lambda x: -x["count"],
        ),
        "by_source": sorted(({"source": k, "count": v} for k, v in by_source.items()), key=lambda x: -x["count"]),
        "timeline": timeline,
        "articles_24h": articles_24h,
        "kev_recent": kev_recent,
        "claude_triaged": sum(1 for r in relevant if r["triage_engine"] == "claude"),
        "last_run": dict(last_run) if last_run else None,
        "agent": {**agent.state, "interval_seconds": config.INTERVAL_SECONDS, "model": _current_model(),
                  "model_name": models.name_of(_current_model()),
                  "claude": credentials.status["claude"], "claude_detail": credentials.status["detail"],
                  "claude_worker": {**agent.claude, "model": _current_model(), "model_name": models.name_of(_current_model())},
                  "models": [m.public() for m in models.all_models()], "models_source": models.source},
    })


def _current_model() -> str | None:
    m = models.current()
    return m.id if m else None


@app.get("/api/incidents")
def incidents():
    days = int(request.args.get("days", 7))
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    q = (request.args.get("q") or "").strip().lower()
    sev = request.args.get("severity")
    cat = request.args.get("category")
    status = request.args.get("status")
    include_noise = request.args.get("noise") == "1"
    with db.connect() as c:
        rows = c.execute(
            "SELECT * FROM incidents WHERE last_seen >= ? AND triage IS NOT NULL ORDER BY score DESC, last_seen DESC",
            (since,),
        ).fetchall()
    out = []
    for r in rows:
        if not include_noise and not r["relevant"]:
            continue
        if sev and r["severity"] != sev:
            continue
        if cat and r["category"] != cat:
            continue
        if status and r["status"] != status:
            continue
        t = db.loads(r["triage"], {})
        if q and q not in (r["title"] + " " + t.get("summary", "") + " " + " ".join(db.loads(r["cves"], []))
                           + " " + " ".join(t.get("threat_actors", []))).lower():
            continue
        out.append({
            "id": r["id"], "title": r["title"], "severity": r["severity"], "priority": r["priority"],
            "category": r["category"], "category_label": CATEGORY_LABEL.get(r["category"], r["category"]),
            "status": r["status"], "first_seen": r["first_seen"], "last_seen": r["last_seen"],
            "sources": db.loads(r["sources"], []), "article_count": r["article_count"],
            "cves": db.loads(r["cves"], []), "engine": r["triage_engine"], "score": r["score"],
            "actively_exploited": t.get("actively_exploited", False),
            "kev": any(ci.get("kev") for ci in t.get("cve_intel", [])),
            "threat_actors": t.get("threat_actors", [])[:3],
            "summary": t.get("summary", "")[:280],
            "relevant": bool(r["relevant"]),
            # Actions are stored most-urgent first (triage.reconcile), so [0] is what to do next.
            "next_action": (t.get("recommended_actions") or [None])[0],
            "kev_due": min((ci["kev_due"] for ci in t.get("cve_intel", []) if ci.get("kev") and ci.get("kev_due")), default=None),
            "model": t.get("_model"),
            "triaged_at": r["triaged_at"],
        })
    return jsonify(out)


@app.get("/api/incidents/<inc_id>")
def incident(inc_id):
    with db.connect() as c:
        r = c.execute("SELECT * FROM incidents WHERE id=?", (inc_id,)).fetchone()
        if not r:
            abort(404)
        arts = c.execute(
            "SELECT source, tier, url, title, published, kind FROM articles WHERE incident_id=? ORDER BY published DESC",
            (inc_id,),
        ).fetchall()
    return jsonify({
        **{k: r[k] for k in ("id", "title", "severity", "priority", "category", "status", "first_seen",
                             "last_seen", "triage_engine", "triaged_at", "article_count")},
        "category_label": CATEGORY_LABEL.get(r["category"], r["category"]),
        "sources": db.loads(r["sources"], []),
        "triage": db.loads(r["triage"], {}),
        "articles": [dict(a) for a in arts],
    })


@app.post("/api/incidents/<inc_id>/status")
def set_status(inc_id):
    _require_local_post()
    status = (request.get_json(silent=True) or {}).get("status")
    if status not in STATUSES:
        abort(400)
    with db.connect() as c:
        if c.execute("UPDATE incidents SET status=? WHERE id=?", (status, inc_id)).rowcount == 0:
            abort(404)
    return jsonify({"ok": True, "status": status})


@app.get("/api/incidents/<inc_id>/iocs.csv")
def iocs_csv(inc_id):
    with db.connect() as c:
        r = c.execute("SELECT triage FROM incidents WHERE id=?", (inc_id,)).fetchone()
    if not r:
        abort(404)
    t = db.loads(r["triage"], {})
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["incident", "type", "indicator"])
    for kind, vals in (t.get("iocs") or {}).items():
        for v in vals:
            w.writerow([inc_id, kind, v])
    for cve in t.get("cves", []):
        w.writerow([inc_id, "cve", cve])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={inc_id}-iocs.csv"})


@app.get("/api/sources")
def sources():
    with db.connect() as c:
        health = {r["feed"]: dict(r) for r in c.execute("SELECT * FROM source_health")}
        counts = {r[0]: r[1] for r in c.execute(
            "SELECT source, COUNT(*) FROM articles WHERE published >= ? GROUP BY source",
            ((datetime.now(timezone.utc) - timedelta(days=7)).isoformat(),),
        )}
    out = []
    for s in load_sources():
        feeds = [health.get(f, {"feed": f}) for f in s.feeds]
        ok = [f for f in feeds if f.get("last_ok") and not f.get("last_error")]
        state = "unknown" if not any(f.get("last_attempt") for f in feeds) else (
            "ok" if len(ok) == len(feeds) else "degraded" if ok else "down")
        out.append({
            "name": s.name, "homepage": s.homepage, "tier": s.tier, "region": s.region, "state": state,
            "articles_7d": counts.get(s.name, 0) + counts.get(f"{s.name} KEV", 0),
            "feeds": feeds,
        })
    return jsonify(out)


@app.get("/api/runs")
def runs():
    with db.connect() as c:
        limit = max(1, min(int(request.args.get("limit", 25)), 500))
        return jsonify([dict(r) for r in c.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,))])


@app.post("/api/run")
def trigger():
    _require_local_post()
    if agent.state["running"]:
        return jsonify({"status": "busy"}), 409
    threading.Thread(target=agent.run_cycle, daemon=True, name="cti-manual-cycle").start()
    return jsonify({"status": "started"}), 202


@app.post("/api/chat")
def chat():
    """One analyst message to the assistant; the reply streams back as server-sent events."""
    _require_local_post()
    body = request.get_json(silent=True) or {}
    if credentials.status["claude"] not in ("on", "unverified"):
        why = {"no_key": "Hunter was started without a working Anthropic API key",
               "off": "Claude is turned off (--no-llm or CTI_LLM=off)"}.get(credentials.status["claude"], credentials.status["detail"])
        return jsonify({"error": f"The assistant needs Claude, and {why}. Restart server.py from a terminal "
                                 "to enter a key, or set ANTHROPIC_API_KEY first."}), 503

    def events():
        for ev in assistant.chat(body.get("conversation_id"), body.get("message", ""),
                                 body.get("incident_id"), body.get("history")):
            yield f"data: {json.dumps(ev)}\n\n"

    return Response(events(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--host", default=config.HOST)
    p.add_argument("--port", type=int, default=config.PORT)
    p.add_argument("--interval", type=int, default=config.INTERVAL_SECONDS, help="seconds between cycles")
    p.add_argument("--no-agent", action="store_true", help="serve the dashboard without the collection loop")
    p.add_argument("--no-llm", action="store_true", help="rules-based triage only; don't ask for an API key")
    p.add_argument("--no-key-prompt", action="store_true", help="never ask for an API key at startup")
    args = p.parse_args()

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        handlers=[logging.StreamHandler(), logging.FileHandler(config.DATA_DIR / "agent.log", encoding="utf-8")],
    )
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    db.init()
    if args.no_llm:
        config.LLM_ENABLED = "off"
    claude_ok = credentials.ensure_claude_credentials(prompt=not args.no_key_prompt) in ("on", "unverified")
    if not args.no_agent:
        if claude_ok:
            threading.Thread(target=agent.claude_worker, daemon=True, name="cti-claude").start()
        config.INTERVAL_SECONDS = args.interval
        threading.Thread(target=agent.loop, args=(args.interval,), daemon=True, name="cti-agent").start()
    print(f"CTI dashboard: http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
