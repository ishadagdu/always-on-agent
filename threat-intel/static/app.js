/* Hunter - vanilla JS, no external dependencies.
   All feed-derived text is untrusted: everything goes through esc() / safeUrl(). */
"use strict";

const SEVS = ["Critical", "High", "Medium", "Low", "Informational"];
const SEV_VAR = { Critical: "--sev-critical", High: "--sev-high", Medium: "--sev-medium", Low: "--sev-low", Informational: "--sev-info" };
const STATUSES = ["new", "investigating", "mitigated", "closed"];
const STATUS_LABEL = { new: "New", investigating: "Investigating", mitigated: "Mitigated", closed: "Closed" };
const WHEN = { immediate: ["immediate", "Now", "Now"], "24h": ["h24", "24 hours", "Within 24 hours"], "7d": ["d7", "7 days", "Within 7 days"], "30d": ["d30", "30 days", "Within 30 days"] };
const MODEL_NAME = { "claude-mythos-5-2": "Claude Mythos 5.2", "claude-fable-5-2": "Claude Fable 5.2", "claude-opus-5-5": "Claude Opus 5.5", "claude-opus-5": "Claude Opus 5", "claude-sonnet-5-5": "Claude Sonnet 5.5" };
const OPEN = new Set(["new", "investigating"]);
const LS_SEEN = "tw-last-seen";
const narrow = matchMedia("(max-width: 1280px)");

const state = {
  days: 7, q: "", sev: new Set(), cat: "", status: "open", onlyNew: false, kevSoon: false, noise: false,
  selected: null, selectedStamp: null, incidents: [], summary: null, sources: [], lastRunId: null, knownIds: null,
  view: "overview", since: 0, openedAt: Date.now(), runs: [], ribbonIds: null,
};

const $ = (sel) => document.querySelector(sel);
const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
function safeUrl(u) { try { const x = new URL(u); return x.protocol === "http:" || x.protocol === "https:" ? x.href : "#"; } catch { return "#"; } }
const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
function modelName(m) {
  if (!m) return "Claude";
  const listed = state.summary && (state.summary.agent.models || []).find((x) => x.id === m);
  if (listed) return listed.name;
  if (MODEL_NAME[m]) return MODEL_NAME[m];
  // claude-haiku-5-5 -> Claude Haiku 5.5 (dated IDs keep their date off)
  const p = m.replace(/-\d{8}$/, "").split("-");
  const words = p.filter((x) => !/^\d+$/.test(x)).map((x) => x[0].toUpperCase() + x.slice(1));
  const ver = p.filter((x) => /^\d+$/.test(x)).join(".");
  return words.join(" ") + (ver ? " " + ver : "");
}
const sevMark = (sev, prio) => `<span class="sev ${esc(sev)}">${esc(sev)}</span>${prio ? ` <span class="prio">${esc(prio)}</span>` : ""}`;
const statusChip = (s) => `<span class="status-chip ${esc(s)}">${esc(STATUS_LABEL[s] || s)}</span>`;
function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "-");
const fmtClock = (ms) => new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
function daysUntil(date) { return Math.ceil((new Date(date + "T23:59:59").getTime() - Date.now()) / 86400000); }
function dueText(date) {
  const d = daysUntil(date);
  if (d < 0) return `<span class="overdue">KEV deadline passed ${-d} d ago</span>`;
  if (d === 0) return `<span class="overdue">KEV deadline today</span>`;
  return `KEV deadline in ${plural(d, "day")}`;
}
const isNew = (i) => new Date(i.first_seen).getTime() > state.since;
const isOpen = (i) => OPEN.has(i.status);

async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { "X-CTI-Client": "dashboard", "Content-Type": "application/json", ...(opts.headers || {}) } });
  if (!r.ok) throw new Error(`${r.status} ${path}`);
  return r.json();
}
function toast(msg) { const t = $("#toast"); t.textContent = msg; t.hidden = false; clearTimeout(toast._t); toast._t = setTimeout(() => (t.hidden = true), 3600); }

/* ---------------------------------------------------------------- last visit */
function initSeen() {
  const stored = +localStorage.getItem(LS_SEEN);
  state.since = stored || Date.now() - 86400000;            // first visit: treat the last 24 h as new
  addEventListener("pagehide", () => {                       // a visit counts once the page was open a minute
    if (Date.now() - state.openedAt > 60000) localStorage.setItem(LS_SEEN, String(Date.now()));
  });
}
function markAllSeen() {
  state.since = Date.now(); localStorage.setItem(LS_SEEN, String(state.since));
  renderAll(); toast("Marked all incidents as seen");
}

/* ---------------------------------------------------------------- polling */
async function refreshSummary() {
  let s;
  try { s = await api(`/api/summary?days=${state.days}`); }
  catch {
    setLive("error", "Can't reach the Hunter server. Retrying…");
    setVerdict("critical", "Can't reach Hunter", "The dashboard isn't getting answers from the Hunter server, so the figures below may be out of date. Check that <b>server.py</b> is still running; this page retries every 15 seconds.");
    document.title = "Hunter: offline";
    return schedule(15000);
  }
  state.summary = s;
  $("#run-now").disabled = s.agent.running;
  $("#run-now").textContent = s.agent.running ? "Checking…" : "Check now";
  renderLive();
  const runId = s.last_run ? s.last_run.id : null;
  const stale = Date.now() - (refreshSummary._full || 0) > 30000;   // Claude upgrades land between sweeps
  if (runId !== state.lastRunId || stale) {
    refreshSummary._full = Date.now();
    const newRun = runId !== state.lastRunId;
    state.lastRunId = runId;
    await Promise.all([loadIncidents(newRun), newRun || !state.sources.length ? loadSources() : null, newRun ? loadRuns() : null]);
  }
  renderOverview(); renderAgent(); renderAssist();
  schedule(s.agent.running ? 3000 : 15000);
}
function schedule(ms) { clearTimeout(schedule._t); schedule._t = setTimeout(refreshSummary, ms); }

function setLive(cls, html) { const el = $("#live"); el.className = `live-pill ${cls}`; $("#live-text").innerHTML = html; }
function renderLive() {
  const s = state.summary; if (!s) return;
  const a = s.agent;
  if (a.running) return setLive("running", `Checking sources <span class="long">(${esc(a.phase)})</span>`);
  const every = Math.round(a.interval_seconds / 60);
  let next = "";
  if (a.next_run) {
    const ms = new Date(a.next_run).getTime() - Date.now();
    next = ms > 0 ? `next in <b>${Math.floor(ms / 60000)}:${String(Math.floor((ms % 60000) / 1000)).padStart(2, "0")}</b>` : "next check starting";
  }
  setLive("idle", `Live<span class="long">, checks every ${every} min</span>${next ? ", " + next : ""}`);
}

/* ---------------------------------------------------------------- data */
async function loadIncidents(newRun) {
  const list = await api(`/api/incidents?days=${state.days}&noise=${state.noise ? 1 : 0}`);
  if (state.knownIds && newRun) {
    const fresh = list.filter((i) => i.relevant && !state.knownIds.has(i.id));
    if (fresh.length) {
      const worst = fresh.filter((i) => i.severity === "Critical" || i.severity === "High").length;
      toast(`${plural(fresh.length, "new incident")} from the latest check${worst ? `, ${worst} critical or high` : ""}`);
    }
  }
  state.knownIds = new Set(list.map((i) => i.id));
  state.incidents = list;
  const cats = [...new Map(list.map((i) => [i.category, i.category_label])).entries()].sort((a, b) => a[1].localeCompare(b[1]));
  $("#f-cat").innerHTML = `<option value="">All categories</option>` + cats.map(([k, v]) => `<option value="${esc(k)}">${esc(v)}</option>`).join("");
  if (!cats.some(([k]) => k === state.cat)) state.cat = "";
  $("#f-cat").value = state.cat;
  renderQueue();
  const sel = state.selected && list.find((i) => i.id === state.selected);
  if (sel && sel.triaged_at !== state.selectedStamp) openDetail(sel.id, { reveal: false });
}

function relevant() { return state.incidents.filter((i) => i.relevant); }

/* ---------------------------------------------------------------- verdict */
const FAVICON = {
  critical: "<path d='M8 .8 15.2 8 8 15.2.8 8Z' fill='#e5484d'/>",
  warning: "<path d='M8 1.2 15.3 14.6H.7Z' fill='#e9b52f'/>",
  good: "<circle cx='8' cy='8' r='6.5' fill='#3fb950'/>",
  unknown: "<circle cx='8' cy='8' r='5.5' fill='none' stroke='#7a8c9b' stroke-width='2'/>",
};
function setVerdict(level, head, subHtml) {
  $("#verdict").className = `verdict ${level}`;
  $("#ov-title").textContent = head;
  $("#ov-sub").innerHTML = subHtml;
  $("#favicon").href = "data:image/svg+xml," + encodeURIComponent(`<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'>${FAVICON[level]}</svg>`);
}

/* ---------------------------------------------------------------- overview */
function renderAll() { renderOverview(); renderQueue(); renderAgent(); }

function renderOverview() {
  if (!state.summary) return;
  const rel = relevant();
  const open = rel.filter(isOpen);
  const crit = open.filter((i) => i.severity === "Critical"), high = open.filter((i) => i.severity === "High");
  const fresh = rel.filter(isNew);
  const kevSoon = open.filter((i) => i.kev_due && daysUntil(i.kev_due) <= 7);
  const overdue = kevSoon.filter((i) => daysUntil(i.kev_due) < 0);
  const today = (i) => Date.now() - new Date(i.first_seen).getTime() < 86400000;

  const urgent = crit.length + high.length;
  const lr = state.summary.last_run, ag = state.summary.agent, w = ag.claude_worker || {};
  const isAre = (n, a = "is", b = "are") => (n === 1 ? a : b);

  // ---- is the watch itself working?
  const health = [];
  const sinceCheck = lr && lr.finished ? Date.now() - new Date(lr.finished).getTime() : Infinity;
  const stalled = !ag.running && sinceCheck > ag.interval_seconds * 2500;      // 2.5 missed intervals
  health.push(ag.running ? { lvl: "ok", name: "Collection", t: "checking sources now" }
    : stalled ? { lvl: "bad", name: "Collection", t: lr ? `no completed check for ${ago(lr.finished).replace(" ago", "")}` : "no check has completed yet", issue: lr ? `Hunter hasn't completed a check for ${ago(lr.finished).replace(" ago", "")}` : "No check has completed yet" }
    : { lvl: "ok", name: "Collection", t: `live, every ${Math.round(ag.interval_seconds / 60)} min` });
  if (state.sources.length) {
    const down = state.sources.filter((x) => x.state === "down" || x.state === "degraded");
    const okN = state.sources.length - down.length;
    health.push(down.length
      ? { lvl: "warn", name: "Sources", t: `${okN} of ${state.sources.length} responding`, issue: `${down.map((x) => x.name).join(", ")} ${isAre(down.length, "isn't", "aren't")} responding` }
      : { lvl: "ok", name: "Sources", t: `all ${state.sources.length} responding` });
  }
  const why = (p) => (!p ? "" : /allows 0 input tokens/.test(p) ? "blocked by a workspace rate limit" : /rate limited/.test(p) ? "rate limited" : /credentials/.test(p) ? "API key rejected" : "paused");
  if (ag.claude === "on" || ag.claude === "unverified") {
    health.push(w.paused
      ? { lvl: "warn", name: "Claude analysis", t: why(w.paused), issue: `Claude analysis is ${why(w.paused)}` }
      : { lvl: "ok", name: "Claude analysis", t: `${modelName(w.model)}, ${w.in_flight ? `analysing ${w.in_flight}` : w.queued ? `${w.queued} waiting` : "caught up"}` });
  } else if (ag.claude === "off") health.push({ lvl: "off", name: "Claude analysis", t: "turned off" });
  else health.push({ lvl: "warn", name: "Claude analysis", t: ag.claude === "no_key" ? "off, no API key" : "unavailable", issue: ag.claude === "no_key" ? "Claude analysis is off because no API key was entered" : "Claude analysis is unavailable" });

  // ---- verdict: worst condition wins
  const bad = health.filter((h) => h.lvl === "bad"), warn = health.filter((h) => h.lvl === "warn");
  const issues = [
    crit.length && `${plural(crit.length, "critical incident")} ${isAre(crit.length)} open`,
    overdue.length && `${plural(overdue.length, "KEV patch deadline")} ${isAre(overdue.length, "has", "have")} passed`,
    ...bad.map((h) => h.issue),
    high.length && `${plural(high.length, "high-severity incident")} ${isAre(high.length)} open`,
    ...warn.map((h) => h.issue),
  ].filter(Boolean);
  const level = crit.length || overdue.length || bad.length ? "critical" : high.length || warn.length ? "warning" : "good";
  const sentence = issues.length
    ? (issues.length > 1 ? issues.slice(0, -1).join(", ") + " and " + issues.at(-1) : issues[0]) + "."
    : "No critical or high incidents are open, no KEV deadline has passed, and every source is responding.";
  setVerdict(level, { critical: "Action needed", warning: "Needs attention", good: "All clear" }[level],
    esc(sentence.charAt(0).toUpperCase() + sentence.slice(1)) + (fresh.length ? ` <b>${plural(fresh.length, "incident")} unseen</b> since your last visit.` : ""));
  document.title = crit.length ? `(${crit.length}) Hunter` : level === "good" ? "Hunter" : "Hunter: needs attention";
  const badge = $("#nav-open"); badge.hidden = !crit.length; badge.textContent = crit.length;

  // ---- big figures
  const freshUrgent = fresh.filter((i) => i.severity === "Critical" || i.severity === "High").length;
  const dueSoon = kevSoon.length - overdue.length;
  const gauges = [
    { key: "crit", value: crit.length, label: sevMark("Critical") + " open", cls: crit.length ? "alarm-critical" : "calm", foot: crit.length ? `${crit.filter(today).length} first seen in the last 24 h` : "None open" },
    { key: "high", value: high.length, label: sevMark("High") + " open", cls: high.length ? "alarm-high" : "calm", foot: high.length ? `${high.filter(today).length} first seen in the last 24 h` : "None open" },
    { key: "kev", value: overdue.length, label: "KEV deadlines passed", cls: overdue.length ? "alarm-critical" : "calm", foot: dueSoon ? `${dueSoon} more due within 7 days` : overdue.length ? "None more due this week" : "None due this week" },
    { key: "new", value: fresh.length, label: "Unseen since last visit", cls: fresh.length ? "alarm-info" : "calm", foot: fresh.length ? `${freshUrgent} critical or high` : "You're up to date" },
  ];
  $("#kpis").innerHTML = gauges.map((g) => `
    <button type="button" class="gauge ${g.cls}" data-k="${g.key}" aria-label="${g.value} ${esc(g.label.replace(/<[^>]+>/g, ""))}. ${esc(g.foot)}. Show these incidents.">
      <span class="g-value">${g.value}</span><span class="g-label">${g.label}</span><span class="g-foot">${esc(g.foot)}</span></button>`).join("");
  $("#kpis").querySelectorAll(".gauge").forEach((b) => b.addEventListener("click", () => applyPreset(b.dataset.k)));

  $("#health").innerHTML = health.map((h) => `<button type="button" class="hchip ${h.lvl}" title="Open Sources & agent"><i aria-hidden="true"></i><b>${esc(h.name)}</b><span class="t">${esc(h.t)}</span></button>`).join("");
  $("#health").querySelectorAll(".hchip").forEach((b) => b.addEventListener("click", () => (location.hash = "#sources")));
  renderRibbon();

  // needs attention: open critical/high first, then anything open
  const attn = (urgent ? [...crit, ...high] : open).slice(0, 6);
  $("#attention").innerHTML = attn.map((i) => {
    const a = i.next_action, w = a ? WHEN[a.timeframe] || ["", a.timeframe, a.timeframe] : null;
    return `<li><button type="button" class="att" data-id="${esc(i.id)}">
      <span class="a-sev">${sevMark(i.severity, i.priority)}</span>
      <span class="a-title">${esc(i.title)}</span>
      <span class="a-meta">${i.status !== "new" ? statusChip(i.status) : ""}${isNew(i) ? `<span class="tag new">Unseen</span>` : ""}<span>${i.kev_due ? dueText(i.kev_due) : `first seen ${ago(i.first_seen)}`}</span></span>
      ${a ? `<span class="a-step"><b>${esc(w[2])}:</b> ${esc(a.action)}</span>` : ""}
    </button></li>`;
  }).join("") || `<li class="empty-note">No open incidents in this period. New ones appear here as soon as a check finds them.</li>`;
  $("#attention").querySelectorAll(".att").forEach((b) => b.addEventListener("click", () => goIncident(b.dataset.id)));
  $("#see-open").textContent = open.length ? `See all ${open.length} open incidents` : "See all incidents";

  // workflow status split by severity
  const maxN = Math.max(1, ...STATUSES.map((s) => rel.filter((i) => i.status === s).length));
  $("#pipeline").innerHTML = STATUSES.map((st) => {
    const rows = rel.filter((i) => i.status === st);
    const segs = SEVS.map((sv) => [sv, rows.filter((i) => i.severity === sv).length]).filter(([, n]) => n);
    const title = segs.map(([sv, n]) => `${n} ${sv}`).join(", ") || "none";
    return `<button type="button" class="pipe" data-status="${st}" title="${esc(STATUS_LABEL[st])}: ${esc(title)}">
      <span class="p-name">${STATUS_LABEL[st]}</span>
      <span class="p-bar" style="width:${(100 * rows.length) / maxN}%">${segs.map(([sv, n]) => `<i style="flex:${n};background:var(${SEV_VAR[sv]})"></i>`).join("")}</span>
      <span class="p-n">${rows.length}</span></button>`;
  }).join("") + `<p class="pipe-note">Bars are split by severity. Change an incident's status from its detail view.</p>`;
  $("#pipeline").querySelectorAll(".pipe").forEach((b) => b.addEventListener("click", () => {
    resetFilters(); state.status = b.dataset.status; syncFilterControls(); location.hash = "#incidents";
  }));

  renderClaudePanel(rel);
  renderTimeline(state.summary.timeline);
  renderCategories(state.summary.by_category);

  const latest = [...rel].sort((a, b) => (b.last_seen > a.last_seen ? 1 : -1)).slice(0, 10);
  $("#activity").innerHTML = latest.map((i) => `<li><button type="button" class="act" data-id="${esc(i.id)}">
      <span class="sev bare ${esc(i.severity)}" title="${esc(i.severity)}">${esc(i.severity)}</span>
      <span class="t">${isNew(i) ? `<span class="tag new">Unseen</span> ` : ""}${esc(i.title)}</span>
      <span class="w">${ago(i.last_seen)}, ${plural(i.sources.length, "source")}</span></button></li>`).join("") || `<li class="muted">No updates yet.</li>`;
  $("#activity").querySelectorAll(".act").forEach((b) => b.addEventListener("click", () => goIncident(b.dataset.id)));
}

function renderClaudePanel(rel) {
  const a = state.summary.agent, w = a.claude_worker || {};
  const done = rel.filter((i) => i.engine === "claude").length;
  const el = $("#claude-panel");
  if (a.claude === "on" || a.claude === "unverified") {
    const pct = rel.length ? Math.round((100 * done) / rel.length) : 0;
    const work = w.in_flight ? `analysing ${w.in_flight} now, ${w.queued} waiting` : w.queued ? `${w.queued} waiting` : "all caught up";
    el.className = "claude-panel";
    el.innerHTML = `<b>${esc(modelName(w.model))}</b> has analysed ${done} of ${rel.length} incidents (${pct}%), ${esc(work)}.
      <div class="meter" aria-hidden="true"><i style="width:${pct}%"></i></div>
      ${w.paused ? `<span class="overdue">Paused: ${esc(w.paused.slice(0, 160))}</span>` : "The rest have rules-based triage until Claude reaches them."}`;
  } else {
    el.className = "claude-panel off";
    el.innerHTML = {
      no_key: "<b>Claude analysis is off: no API key.</b> Restart the server from a terminal to enter one, or set ANTHROPIC_API_KEY. All incidents have rules-based triage for now.",
      off: "<b>Claude analysis is turned off.</b> All incidents have rules-based triage.",
      unavailable: `<b>Claude analysis is unavailable.</b> ${esc(a.claude_detail)}.`,
    }[a.claude] || "<b>Claude analysis status unknown.</b>";
  }
}

function applyPreset(k) {
  resetFilters();
  if (k === "crit") state.sev.add("Critical");
  if (k === "high") state.sev.add("High");
  if (k === "new") { state.onlyNew = true; state.status = ""; }
  if (k === "kev") state.kevSoon = true;
  if (k === "inv") state.status = "investigating";
  syncFilterControls(); location.hash = "#incidents";
}

/* ---------------------------------------------------------------- watch ribbon */
// The last 24 hours: one tick per completed check, one severity mark per incident at the moment it
// was first seen. Marks that weren't there on the previous render drop in, so arrivals are noticed.
function glyph(sev, cx, cy, r) {
  const f = `fill="var(${SEV_VAR[sev] || "--dim"})"`;
  if (sev === "Critical") return `<path class="glyph" ${f} d="M${cx},${cy - r - 1} L${cx + r + 1},${cy} L${cx},${cy + r + 1} L${cx - r - 1},${cy} Z"/>`;
  if (sev === "High") return `<path class="glyph" ${f} d="M${cx},${cy - r} L${cx + r},${cy + r * 0.85} L${cx - r},${cy + r * 0.85} Z"/>`;
  if (sev === "Medium") return `<rect class="glyph" ${f} x="${cx - r * 0.85}" y="${cy - r * 0.85}" width="${r * 1.7}" height="${r * 1.7}"/>`;
  if (sev === "Low") return `<circle class="glyph" ${f} cx="${cx}" cy="${cy}" r="${r * 0.9}"/>`;
  return `<circle class="glyph" fill="none" stroke="var(--sev-info)" stroke-width="1.5" cx="${cx}" cy="${cy}" r="${r * 0.8}"/>`;
}

function renderRibbon() {
  const el = $("#ribbon");
  if (!el.offsetParent) return;
  const W = el.clientWidth || 900, H = 150, padR = 44, axisY = 104, now = Date.now(), from = now - 86400000;
  const x = (t) => ((t - from) / 86400000) * (W - padR);
  const rank = (s) => SEVS.indexOf(s);
  const arrivals = relevant().filter((i) => new Date(i.first_seen).getTime() >= from)
    .sort((a, b) => rank(a.severity) - rank(b.severity));
  const checks = state.runs.filter((r) => r.finished && new Date(r.started).getTime() >= from);

  let svg = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="${checks.length} checks and ${arrivals.length} new incidents in the last 24 hours">`;
  // hour grid and labels every 3 hours
  const h0 = new Date(from); h0.setMinutes(0, 0, 0);
  for (let t = h0.getTime() + 3600000; t < now; t += 3600000) {
    const d = new Date(t), X = x(t);
    if (d.getHours() % 3 === 0) {
      svg += `<line class="hour" x1="${X}" x2="${X}" y1="6" y2="${axisY}"/>`;
      svg += `<text class="lbl" x="${X}" y="${H - 6}" text-anchor="middle">${d.toLocaleTimeString([], { hour: "numeric" })}</text>`;
    }
  }
  svg += `<line class="axis" x1="0" x2="${W - padR}" y1="${axisY}" y2="${axisY}"/>`;
  // checks as ticks below the axis: taller when the check found new articles
  checks.forEach((r) => {
    const X = x(new Date(r.started).getTime()), found = r.new_articles > 0;
    svg += `<line class="tick ${found ? "found" : ""} ${esc(r.status)}" x1="${X}" x2="${X}" y1="${axisY + 3}" y2="${axisY + (found ? 18 : 9)}"/>`;
    svg += `<rect class="tick-hit" data-run="${r.id}" x="${X - 3}" y="${axisY}" width="6" height="22"/>`;
  });
  // incident marks stacked in 12px columns, most severe at the bottom
  const col = 13, step = 13, maxStack = 6, stacks = new Map();
  arrivals.forEach((i) => {
    const c = Math.round(x(new Date(i.first_seen).getTime()) / col);
    if (!stacks.has(c)) stacks.set(c, []);
    stacks.get(c).push(i);
  });
  const fresh = new Set();
  stacks.forEach((items, c) => {
    const cx = Math.min(c * col, W - padR - 6);
    items.slice(0, maxStack).forEach((i, k) => {
      const cy = axisY - 10 - k * step;
      const isFresh = state.ribbonIds && !state.ribbonIds.has(i.id);
      if (isFresh) fresh.add(i.id);
      svg += `<g class="mk ${isFresh ? "drop" : ""}" data-id="${esc(i.id)}" tabindex="0" role="button" aria-label="${esc(i.severity)}: ${esc(i.title)}"
        ${isFresh ? `style="animation-delay:${fresh.size * 60}ms"` : ""}><circle class="hit" cx="${cx}" cy="${cy}" r="8"/>${glyph(i.severity, cx, cy, 5)}</g>`;
    });
    if (items.length > maxStack) svg += `<text class="more" x="${cx}" y="${axisY - 10 - maxStack * step + 3}" text-anchor="middle">+${items.length - maxStack}</text>`;
  });
  // now marker
  const nx = W - padR;
  svg += `<line class="now" x1="${nx}" x2="${nx}" y1="6" y2="${axisY + 20}"/><text class="now-lbl" x="${nx + 6}" y="${axisY + 4}">now</text></svg>`;
  el.innerHTML = svg;
  state.ribbonIds = new Set(arrivals.map((i) => i.id));
  $("#ribbon-key").textContent = `${plural(checks.length, "check")}, ${plural(arrivals.length, "new incident")}. Taller ticks found new articles.`;

  const tt = $("#tooltip");
  const show = (ev, html) => { tt.innerHTML = html; tt.hidden = false; tt.style.left = Math.min(ev.clientX + 14, innerWidth - 300) + "px"; tt.style.top = ev.clientY + 14 + "px"; };
  el.querySelectorAll(".mk").forEach((g) => {
    const i = state.incidents.find((x) => x.id === g.dataset.id);
    g.addEventListener("mousemove", (ev) => show(ev, `<div class="tt-h">${esc(i.title)}</div><div class="tt-r"><span class="sev ${esc(i.severity)}">${esc(i.severity)}</span><span>first seen ${fmtTime(i.first_seen)}</span></div>`));
    g.addEventListener("mouseleave", () => (tt.hidden = true));
    g.addEventListener("click", () => goIncident(i.id));
    g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); goIncident(i.id); } });
  });
  el.querySelectorAll(".tick-hit").forEach((h) => {
    const r = checks.find((x) => String(x.id) === h.dataset.run);
    h.addEventListener("mousemove", (ev) => show(ev, `<div class="tt-h">Check at ${fmtClock(new Date(r.started).getTime())}</div><div>${plural(r.new_articles, "new article")}, ${plural(r.new_incidents, "new incident")}${r.status === "partial" ? ", some sources failed" : ""}</div>`));
    h.addEventListener("mouseleave", () => (tt.hidden = true));
  });
}

/* ---------------------------------------------------------------- charts */
function renderLegend() { $("#sev-legend").innerHTML = SEVS.map((s) => `<span class="sev ${s}">${s}</span>`).join(""); }

function renderTimeline(rows) {
  const el = $("#timeline");
  if (!el.offsetParent) return;                               // hidden tab: render when shown
  const W = el.clientWidth || 600, H = 200, padL = 28, padB = 22, padT = 6;
  const max = Math.max(4, ...rows.map((r) => SEVS.reduce((a, s) => a + r[s], 0)));
  const step = Math.pow(10, Math.floor(Math.log10(max)));
  const tick = [1, 2, 5, 10].map((m) => m * step).find((t) => max / t <= 4) || step * 10;
  const top = Math.ceil(max / tick) * tick;
  const y = (v) => H - padB - ((H - padB - padT) * v) / top;
  const n = rows.length, slot = (W - padL) / n, bw = Math.min(38, slot * 0.56);
  let svg = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none"><g class="axis">`;
  for (let v = tick; v <= top; v += tick) svg += `<line class="gridline" x1="${padL}" x2="${W}" y1="${y(v)}" y2="${y(v)}"/><text x="${padL - 8}" y="${y(v) + 4}" text-anchor="end">${v}</text>`;
  svg += `<line class="baseline" x1="${padL}" x2="${W}" y1="${y(0)}" y2="${y(0)}"/>`;
  rows.forEach((r, i) => {
    const label = n > 10 && i % 2 ? "" : new Date(r.date + "T00:00:00Z").toLocaleDateString([], { month: "short", day: "numeric", timeZone: "UTC" });
    svg += `<text x="${padL + slot * i + slot / 2}" y="${H - 5}" text-anchor="middle">${label}</text>`;
  });
  svg += `</g>`;
  rows.forEach((r, i) => {
    const x = padL + slot * i + (slot - bw) / 2;
    let base = 0;
    const segs = SEVS.filter((s) => r[s] > 0);
    segs.forEach((s, j) => {
      const y0 = y(base), y1 = y(base + r[s]), gap = j < segs.length - 1 ? 2 : 0;
      const h = Math.max(1, y0 - y1 - gap), isTop = j === segs.length - 1, rad = isTop ? Math.min(4, h / 2) : 0, yTop = y1 + gap;
      svg += isTop
        ? `<path d="M${x},${y0} V${yTop + rad} Q${x},${yTop} ${x + rad},${yTop} H${x + bw - rad} Q${x + bw},${yTop} ${x + bw},${yTop + rad} V${y0} Z" fill="${css(SEV_VAR[s])}"/>`
        : `<rect x="${x}" y="${yTop}" width="${bw}" height="${h}" fill="${css(SEV_VAR[s])}"/>`;
      base += r[s];
    });
    svg += `<rect class="hit" data-i="${i}" x="${padL + slot * i}" y="${padT}" width="${slot}" height="${H - padB - padT}"/>`;
  });
  el.innerHTML = svg + `</svg>`;
  const tt = $("#tooltip");
  el.querySelectorAll(".hit").forEach((h) => {
    h.addEventListener("mousemove", (ev) => {
      const r = rows[+h.dataset.i], total = SEVS.reduce((a, s) => a + r[s], 0);
      tt.innerHTML = `<div class="tt-h">${new Date(r.date + "T00:00:00Z").toLocaleDateString([], { weekday: "long", month: "short", day: "numeric", timeZone: "UTC" })}</div>` +
        SEVS.filter((s) => r[s]).map((s) => `<div class="tt-r"><span class="sev ${s}">${s}</span><span>${r[s]}</span></div>`).join("") +
        `<div class="tt-r tt-t"><span>${total ? "New incidents" : "No new incidents"}</span><span>${total || ""}</span></div>`;
      tt.hidden = false; tt.style.left = Math.min(ev.clientX + 14, innerWidth - 200) + "px"; tt.style.top = ev.clientY + 14 + "px";
    });
    h.addEventListener("mouseleave", () => (tt.hidden = true));
  });
}

function renderCategories(cats) {
  const el = $("#categories");
  if (!cats.length) { el.innerHTML = `<p class="muted">Categories appear after the first check.</p>`; return; }
  const max = Math.max(...cats.map((r) => r.count));
  el.innerHTML = cats.map((r) => `<button type="button" class="hbar" data-key="${esc(r.category)}" title="${esc(r.label)}: ${r.count}">
      <span class="name">${esc(r.label)}</span><span class="track"><span class="fill" style="width:${(100 * r.count) / max}%"></span></span><span class="num">${r.count}</span></button>`).join("");
  el.querySelectorAll(".hbar").forEach((b) => b.addEventListener("click", () => {
    resetFilters(); state.cat = b.dataset.key; state.status = ""; syncFilterControls(); location.hash = "#incidents";
  }));
}

/* ---------------------------------------------------------------- incidents */
function filtersActive() { return state.q || state.sev.size || state.cat || state.status !== "open" || state.onlyNew || state.kevSoon; }
function resetFilters() { state.q = ""; state.sev.clear(); state.cat = ""; state.status = "open"; state.onlyNew = false; state.kevSoon = false; }
function syncFilterControls() {
  $("#f-q").value = state.q; $("#f-cat").value = state.cat; $("#f-status").value = state.status;
  $("#f-new").checked = state.onlyNew; $("#f-kev").checked = state.kevSoon;
  document.querySelectorAll("#f-sev .chip").forEach((c) => c.setAttribute("aria-pressed", state.sev.has(c.dataset.s)));
  renderQueue();
}

function renderQueue() {
  const q = state.q.toLowerCase();
  const rows = state.incidents.filter((i) =>
    (!state.sev.size || state.sev.has(i.severity)) &&
    (!state.cat || i.category === state.cat) &&
    (state.status === "" || (state.status === "open" ? isOpen(i) : i.status === state.status)) &&
    (!state.onlyNew || isNew(i)) &&
    (!state.kevSoon || (i.kev_due && daysUntil(i.kev_due) <= 7 && isOpen(i))) &&
    (!q || [i.title, i.summary, i.id, i.category_label, ...i.cves, ...i.threat_actors, ...i.sources].join(" ").toLowerCase().includes(q)));
  $("#q-count").textContent = `${rows.length} of ${state.incidents.length}`;
  $("#clear-filters").hidden = !filtersActive();
  const body = $("#q-body");
  if (!rows.length) {
    body.innerHTML = `<tr><td colspan="4" class="empty">${state.incidents.length
      ? `No incidents match these filters. <button type="button" class="link" data-clear>Clear filters</button>`
      : "The first check is still running. Incidents appear here as soon as it finishes."}</td></tr>`;
    const c = body.querySelector("[data-clear]"); if (c) c.addEventListener("click", () => { resetFilters(); syncFilterControls(); });
    return;
  }
  body.innerHTML = rows.map((i) => `
    <tr data-id="${esc(i.id)}" class="${i.id === state.selected ? "selected" : ""}" tabindex="0">
      <td>${sevMark(i.severity, i.priority)}</td>
      <td>
        <div class="t">${isNew(i) ? `<span class="tag new">Unseen</span> ` : ""}${esc(i.title)}</div>
        <div class="s">${esc(i.summary)}</div>
        <div class="tags">
          ${i.kev ? `<span class="tag kev">CISA KEV</span>` : ""}${i.kev_due && isOpen(i) ? `<span class="tag">${dueText(i.kev_due)}</span>` : ""}
          ${i.actively_exploited && !i.kev ? `<span class="tag exploited">Exploited</span>` : ""}
          ${i.cves.slice(0, 2).map((c) => `<span class="tag cve">${esc(c)}</span>`).join("")}${i.cves.length > 2 ? `<span class="tag cve">+${i.cves.length - 2} more</span>` : ""}
          ${i.threat_actors.map((a) => `<span class="tag">${esc(a)}</span>`).join("")}
        </div>
        <div class="meta">${esc(i.category_label)}, ${plural(i.sources.length, "source")}, ${plural(i.article_count, "article")}, ${i.engine === "claude" ? `analysed by ${esc(modelName(i.model))}` : "rules-based triage"}</div>
      </td>
      <td>${statusChip(i.status)}</td>
      <td class="num">${ago(i.last_seen)}</td>
    </tr>`).join("");
  body.querySelectorAll("tr[data-id]").forEach((tr) => {
    tr.addEventListener("click", () => openDetail(tr.dataset.id));
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openDetail(tr.dataset.id); } });
  });
}

function goIncident(id) { location.hash = `#incidents/${encodeURIComponent(id)}`; }

/* ---------------------------------------------------------------- detail */
const doneKey = (id) => `cti-done-${id}`;
function closeDrawer() {
  document.body.classList.remove("drawer-open"); $("#scrim").hidden = true;
  const row = state.selected && document.querySelector(`#q-body tr[data-id="${CSS.escape(state.selected)}"]`);
  if (row) row.focus();
}

async function openDetail(id, { reveal = true } = {}) {
  state.selected = id;
  if (state.view === "incidents" && location.hash !== `#incidents/${encodeURIComponent(id)}`) history.replaceState(null, "", `#incidents/${encodeURIComponent(id)}`);
  document.querySelectorAll("#q-body tr").forEach((tr) => tr.classList.toggle("selected", tr.dataset.id === id));
  let d;
  try { d = await api(`/api/incidents/${encodeURIComponent(id)}`); } catch { toast(`Couldn't load ${id}`); return; }
  state.selectedStamp = d.triaged_at;
  const t = d.triage || {};
  const done = new Set(JSON.parse(localStorage.getItem(doneKey(id)) || "[]"));
  const list = (arr, empty) => (arr && arr.length ? `<ul class="plain">${arr.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : `<p class="muted">${empty}</p>`);
  const chips = (arr) => (arr && arr.length ? `<div class="tags">${arr.map((x) => `<span class="tag">${esc(x)}</span>`).join("")}</div>` : `<span class="muted">Not reported</span>`);
  const iocs = t.iocs || {};
  const iocCount = Object.values(iocs).reduce((a, v) => a + v.length, 0);
  const cveRows = (t.cve_intel || []).map((c) => `
    <tr><td class="mono"><a href="https://nvd.nist.gov/vuln/detail/${esc(c.cve)}" target="_blank" rel="noopener noreferrer">${esc(c.cve)}</a></td>
    <td class="num">${c.cvss != null ? `${esc(c.cvss)} <span class="muted">${esc(c.cvss_severity || "")}</span>` : `<span class="muted">Not scored yet</span>`}</td>
    <td class="num">${c.epss != null ? `${(c.epss * 100).toFixed(1)}%` : `<span class="muted">-</span>`}</td>
    <td>${c.kev ? `<span class="tag kev">Listed</span> <span class="muted">fix by ${esc(c.kev_due || "")}</span>` : `<span class="muted">Not listed</span>`}</td></tr>`).join("");
  const engine = d.triage_engine === "claude" ? `${esc(modelName(t._model))}, ${esc(t.confidence || "")} confidence` : "Rules-based, waiting for Claude";

  $("#detail").innerHTML = `
    <div class="d-top">
      <div class="left">${sevMark(d.severity, d.priority)} <span class="muted">${esc(d.category_label)}</span></div>
      <div class="left">
        <select id="d-status" aria-label="Incident status">${STATUSES.map((s) => `<option ${s === d.status ? "selected" : ""} value="${s}">${STATUS_LABEL[s]}</option>`).join("")}</select>
        <button type="button" class="btn ghost small" id="d-ask">Ask Hunter</button>
        <button type="button" class="btn ghost small d-close" id="d-close">Close</button>
      </div>
    </div>
    <h2 class="d-title">${esc(d.title)}</h2>
    <dl class="d-facts">
      <dt>Reference</dt><dd class="mono">${esc(d.id)}</dd>
      <dt>First seen</dt><dd>${fmtTime(d.first_seen)}</dd>
      <dt>Last update</dt><dd>${ago(d.last_seen)}</dd>
      <dt>Reporting</dt><dd>${plural(d.sources.length, "source")}, ${plural(d.article_count, "article")}</dd>
      <dt>Analysis</dt><dd>${engine}</dd>
    </dl>
    <section class="d-sec"><h3>Summary</h3><p>${esc(t.summary)}</p></section>
    <section class="d-sec"><h3>Why it's rated ${esc(d.severity)}</h3><p class="rationale" style="--c:${css(SEV_VAR[d.severity] || "--dim")}">${esc(t.severity_rationale)}</p></section>
    <section class="d-sec"><h3>Recommended actions</h3>
      <ul class="actions">${(t.recommended_actions || []).map((a, i) => {
        const w = WHEN[a.timeframe] || ["", a.timeframe];
        return `<li class="${done.has(i) ? "done" : ""}"><input type="checkbox" data-i="${i}" ${done.has(i) ? "checked" : ""} aria-label="Mark done: ${esc(a.action)}">
          <span class="txt">${esc(a.action)}</span><span class="tf ${w[0]}">${esc(w[1])}</span><span class="owner">${esc(a.owner)}</span></li>`;
      }).join("") || `<li><span></span><span class="muted">No actions recommended.</span></li>`}</ul></section>
    <section class="d-sec"><h3>Mitigations</h3>${list(t.mitigations, "None identified in the reporting.")}</section>
    ${t.detection_opportunities && t.detection_opportunities.length ? `<section class="d-sec"><h3>Detection and hunting</h3>${list(t.detection_opportunities)}</section>` : ""}
    ${cveRows ? `<section class="d-sec"><h3>Vulnerabilities</h3><div class="table-wrap"><table class="cvetable"><thead><tr><th>CVE</th><th>CVSS</th><th>EPSS</th><th>CISA KEV</th></tr></thead><tbody>${cveRows}</tbody></table></div></section>` : ""}
    <section class="d-sec"><h3>Threat context</h3>
      <dl class="kv">
        <dt>Exploited in the wild</dt><dd>${t.actively_exploited ? `<span class="tag exploited">Yes</span>` : "No evidence reported"}</dd>
        <dt>Threat actors</dt><dd>${chips(t.threat_actors)}</dd>
        <dt>Malware</dt><dd>${chips(t.malware_families)}</dd>
        <dt>Affected products</dt><dd>${chips(t.affected_vendors_products)}</dd>
        <dt>Targeted sectors</dt><dd>${chips(t.targeted_sectors)}</dd>
        <dt>Targeted regions</dt><dd>${chips(t.targeted_regions)}</dd>
        <dt>ATT&amp;CK techniques</dt><dd>${t.attack_techniques && t.attack_techniques.length ? `<div class="tags">${t.attack_techniques.map((x) => `<a class="tag" target="_blank" rel="noopener noreferrer" href="https://attack.mitre.org/techniques/${esc(String(x.id).replace(".", "/"))}/">${esc(x.id)}${x.name ? " " + esc(x.name) : ""}</a>`).join("")}</div>` : `<span class="muted">Not reported</span>`}</dd>
      </dl></section>
    <section class="d-sec"><h3>Indicators of compromise <span class="count">${iocCount}</span></h3>
      ${iocCount ? `<div class="ioc-list">${Object.entries(iocs).map(([k, v]) => v.map((x) => `${esc(k.padEnd(7))} ${esc(x)}`).join("\n")).join("\n")}</div>
      <div class="ioc-actions"><button class="btn ghost small" id="copy-iocs" type="button">Copy indicators</button><a class="btn ghost small" href="/api/incidents/${encodeURIComponent(d.id)}/iocs.csv">Download CSV</a></div>`
      : `<p class="muted">The sources published no defanged indicators, hashes or public IPs.</p>`}</section>
    ${t.open_questions && t.open_questions.length ? `<section class="d-sec"><h3>Open questions</h3>${list(t.open_questions)}</section>` : ""}
    <section class="d-sec"><h3>Sources</h3>
      <ul class="src-list">${d.articles.map((a) => `<li><a href="${esc(safeUrl(a.url))}" target="_blank" rel="noopener noreferrer">${esc(a.title)}</a>
        <div class="who">${esc(a.source)}, ${esc(a.tier)}, ${fmtTime(a.published)}</div></li>`).join("")}</ul></section>`;

  $("#d-status").addEventListener("change", async (e) => {
    try {
      await api(`/api/incidents/${encodeURIComponent(id)}/status`, { method: "POST", body: JSON.stringify({ status: e.target.value }) });
      const inc = state.incidents.find((x) => x.id === id); if (inc) inc.status = e.target.value;
      renderQueue(); renderOverview(); toast(`Marked ${STATUS_LABEL[e.target.value].toLowerCase()}`);
    } catch { toast("Status not saved: the server didn't accept the change."); }
  });
  $("#d-close").addEventListener("click", closeDrawer);
  $("#d-ask").addEventListener("click", () => { assist.pinned = id; assist.dismissed = null; if (narrow.matches) closeDrawer(); openAssist(); });
  if (assist.open) renderAssist();
  $("#detail").querySelectorAll(".actions input").forEach((cb) => cb.addEventListener("change", () => {
    const i = +cb.dataset.i; cb.checked ? done.add(i) : done.delete(i);
    cb.closest("li").classList.toggle("done", cb.checked);
    localStorage.setItem(doneKey(id), JSON.stringify([...done]));
  }));
  const copy = $("#copy-iocs");
  if (copy) copy.addEventListener("click", async () => { await navigator.clipboard.writeText(Object.values(iocs).flat().join("\n")); toast(`Copied ${plural(iocCount, "indicator")}`); });
  if (reveal && narrow.matches && state.view === "incidents") { document.body.classList.add("drawer-open"); $("#scrim").hidden = false; $("#detail").scrollTop = 0; $("#detail").focus(); }
  else if (reveal) $("#detail").scrollTop = 0;
}

/* ---------------------------------------------------------------- sources & agent */
function plainError(e) {
  if (/timed? ?out|Timeout/i.test(e)) return "The site didn't answer within the time limit.";
  const code = (e.match(/\b(4\d\d|5\d\d)\b/) || [])[1];
  if (code === "403") return "The site refused the request (HTTP 403).";
  if (code) return `The site returned HTTP ${code}.`;
  if (/resolve|getaddrinfo|Name or service/i.test(e)) return "The site's address couldn't be found.";
  return e.slice(0, 90);
}
const HEALTH = { ok: "Responding", degraded: "Partly responding", down: "Not responding", unknown: "Not checked yet" };

async function loadSources() {
  state.sources = await api("/api/sources");
  const ok = state.sources.filter((s) => s.state === "ok").length;
  const bad = state.sources.filter((s) => s.state === "down" || s.state === "degraded");
  $("#nav-warn").hidden = !bad.length;
  $("#src-summary").textContent = `${ok} of ${state.sources.length} responding`;
  $("#src-lede").textContent = bad.length
    ? `${bad.map((s) => s.name).join(", ")} ${bad.length === 1 ? "isn't" : "aren't"} responding; the other ${ok} sources are checked normally. Failing sources are retried every 30 minutes.`
    : `All ${state.sources.length} sources are responding.`;
  $("#src-table tbody").innerHTML = state.sources.map((s) => {
    const err = s.feeds.map((f) => f.last_error).filter(Boolean)[0];
    const lastOk = s.feeds.map((f) => f.last_ok).filter(Boolean).sort().pop();
    return `<tr><td><a href="${esc(safeUrl(s.homepage))}" target="_blank" rel="noopener noreferrer">${esc(s.name)}</a></td>
      <td class="muted">${esc(s.tier)}</td>
      <td><span class="health ${esc(s.state)}">${esc(HEALTH[s.state] || s.state)}</span>${s.state !== "ok" && err ? `<span class="err-note">${esc(plainError(err))}</span>` : ""}</td>
      <td>${lastOk ? ago(lastOk) : "never"}</td><td class="r">${s.articles_7d}</td></tr>`;
  }).join("");
}

async function loadRuns() {
  state.runs = await api("/api/runs?limit=320");          // ~a day of 5-minute checks, for the ribbon
  const runs = state.runs.slice(0, 15);
  $("#runs-table tbody").innerHTML = runs.map((r, n) => {
    const dur = r.finished ? Math.round((new Date(r.finished) - new Date(r.started)) / 1000) : null;
    const errs = JSON.parse(r.errors || "[]");
    const res = { ok: ["res-ok", "Completed"], partial: ["res-partial", `Completed, ${plural(errs.length, "source error")}`], running: ["", "Running"], failed: ["res-failed", "Failed"] }[r.status] || ["", r.status];
    const log = [r.log, ...errs.map((e) => "error: " + e)].filter(Boolean).join("\n");
    return `<tr class="runs-row" data-n="${n}" tabindex="0" aria-expanded="false"><td>${fmtTime(r.started)}</td><td class="${res[0]}">${esc(res[1])}</td>
      <td class="r">${r.new_articles}</td><td class="r">${r.new_incidents}</td><td class="r">${r.updated_incidents}</td><td class="r">${dur != null ? (dur >= 60 ? `${Math.floor(dur / 60)}m ${dur % 60}s` : `${dur}s`) : "-"}</td></tr>
      <tr class="runs-log" data-n="${n}" hidden><td colspan="6"><pre>${esc(log || "No log.")}</pre></td></tr>`;
  }).join("") || `<tr><td colspan="6" class="empty">No checks yet.</td></tr>`;
  document.querySelectorAll(".runs-row").forEach((tr) => {
    const toggle = () => { const log = document.querySelector(`.runs-log[data-n="${tr.dataset.n}"]`); log.hidden = !log.hidden; tr.setAttribute("aria-expanded", !log.hidden); };
    tr.addEventListener("click", toggle);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
  });
}

function renderAgent() {
  const s = state.summary; if (!s) return;
  const a = s.agent, w = a.claude_worker || {}, lr = s.last_run;
  const every = Math.round(a.interval_seconds / 60);
  const rows = [
    ["Schedule", `Checks all sources every ${plural(every, "minute")}`],
    ["Status", a.running ? `Checking now (${esc(a.phase)})` : a.next_run ? `Next check ${fmtClock(new Date(a.next_run).getTime())}` : "Idle"],
    ["Last check", lr && lr.finished ? `${ago(lr.finished)}, ${plural(lr.new_articles, "new article")}, ${plural(lr.new_incidents, "new incident")}` : "None yet"],
    ["Articles, last 24 h", s.articles_24h],
    ["New CISA KEV entries", `${s.kev_recent} in this period`],
    ["Non-threat items hidden", s.filtered_noise],
  ];
  $("#agent-facts").innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("");
  const rel = relevant(), done = rel.filter((i) => i.engine === "claude").length;
  const on = a.claude === "on" || a.claude === "unverified";
  const crows = on ? [
    ["Status", w.paused ? `<span class="overdue">Paused: ${esc(w.paused.slice(0, 200))}</span>` : w.in_flight ? `Analysing ${w.in_flight} incident(s)` : w.queued ? "Working through the queue" : "Caught up"],
    ["Model", `${esc(modelName(w.model))} <span class="muted">(${esc(w.model || "")})</span>`],
    ["Models on this key", modelList(a)],
    ["Effort", esc(w.effort || "")],
    ["Analysed", `${done} of ${rel.length} incidents in this period`],
    ["Waiting", w.queued ?? "-"],
    ["Failed attempts", `${w.failed || 0} <span class="muted">(retried after an hour)</span>`],
    ["Setup", esc(a.claude_detail || "")],
  ] : [["Status", { no_key: "Off: no API key. Restart the server from a terminal to enter one.", off: "Turned off", unavailable: `Unavailable: ${esc(a.claude_detail)}` }[a.claude] || "Unknown"]];
  $("#claude-facts").innerHTML = crows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("");
}

/* ---------------------------------------------------------------- assistant */
// Claude, on the same key and model list as triage, answering from Hunter's data. Replies stream
// over server-sent events. Model text is untrusted too: md() escapes everything before formatting.
const AS_STORE = "hunter-chat";
const INC_RE = /\[?\b(INC-\d{8}-[0-9A-F]{6})\b\]?/gi;
const SUGGEST = [
  "What needs my attention first, and why?",
  "Draft a plan for the next 24 hours covering the open critical incidents",
  "Which KEV deadlines have passed, and what's the fix for each?",
  "Write a short status update on current threats for my manager",
];
const SUGGEST_INC = [
  "Explain this incident in plain terms: does it affect us, and how badly?",
  "Build a response plan for this incident",
  "What should we hunt for in our logs?",
  "What's still unknown, and how do we find out?",
];
const assist = { open: false, convId: null, turns: [], busy: false, ctrl: null, pinned: null, dismissed: null };

function mdInline(s) {
  return s
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/(^|[\s(])\*([^*\s][^*]*?)\*(?=[\s).,;:!?]|$)/g, "$1<em>$2</em>")
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, (_, t, u) => `<a href="${u}" target="_blank" rel="noopener noreferrer">${t}</a>`)
    .replace(INC_RE, (_, id) => `<button type="button" class="inc-ref" data-inc="${id.toUpperCase()}">${id.toUpperCase()}</button>`);
}
function mdList(lines, i) {
  const items = [];
  while (i < lines.length) {
    const m = lines[i].match(/^(\s*)([-*+]|\d+[.)])\s+(.*)$/);
    if (m) { items.push({ ind: m[1].length, ord: /\d/.test(m[2]), text: m[3] }); i++; continue; }
    if (items.length && lines[i].trim() && /^\s{2,}/.test(lines[i])) { items[items.length - 1].text += "<br>" + lines[i].trim(); i++; continue; }
    break;
  }
  let html = "";
  const stack = [];
  for (const it of items) {
    while (stack.length > 1 && it.ind < stack[stack.length - 1].ind) html += `</li></${stack.pop().tag}>`;
    const top = stack[stack.length - 1];
    if (!top || it.ind > top.ind) { const tag = it.ord ? "ol" : "ul"; stack.push({ ind: it.ind, tag }); html += `<${tag}>`; }
    else html += "</li>";
    html += `<li>${mdInline(it.text)}`;
  }
  while (stack.length) html += `</li></${stack.pop().tag}>`;
  return [html, i];
}
function mdTable(rows) {
  const cells = (r) => r.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
  const body = rows.filter((r) => !(/^[\s|:-]+$/.test(r) && r.includes("-"))).map(cells);
  if (!body.length) return "";
  const [head, ...rest] = body;
  return `<div class="tbl"><table><thead><tr>${head.map((c) => `<th>${mdInline(c)}</th>`).join("")}</tr></thead>
    <tbody>${rest.map((r) => `<tr>${r.map((c) => `<td>${mdInline(c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}
function md(src) {
  const lines = esc(src).split("\n");
  const block = /^(#{1,6}\s|```|\s*([-*+]|\d+[.)])\s+|\s*\|)/;
  let html = "", i = 0;
  while (i < lines.length) {
    const l = lines[i];
    let m;
    if (/^```/.test(l)) {
      const buf = []; i++;
      while (i < lines.length && !/^```/.test(lines[i])) buf.push(lines[i++]);
      i++; html += `<pre><code>${buf.join("\n")}</code></pre>`; continue;
    }
    if ((m = l.match(/^(#{1,6})\s+(.*)$/))) { html += m[1].length <= 2 ? `<h4>${mdInline(m[2])}</h4>` : `<h5>${mdInline(m[2])}</h5>`; i++; continue; }
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(l)) { html += "<hr>"; i++; continue; }
    if (/^\s*\|.*\|\s*$/.test(l)) {
      const rows = [];
      while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) rows.push(lines[i++]);
      html += mdTable(rows); continue;
    }
    if (/^\s*([-*+]|\d+[.)])\s+/.test(l)) { const [h, j] = mdList(lines, i); html += h; i = j; continue; }
    if (!l.trim()) { i++; continue; }
    const buf = [];
    while (i < lines.length && lines[i].trim() && (buf.length === 0 || !block.test(lines[i]))) buf.push(lines[i++].replace(/^&gt;\s?/, ""));
    html += `<p>${mdInline(buf.join("<br>"))}</p>`;
  }
  return html;
}

function assistContextId() {
  if (assist.pinned) return assist.pinned;
  return state.view === "incidents" && state.selected && state.selected !== assist.dismissed ? state.selected : null;
}
function assistAvailable() {
  const a = state.summary && state.summary.agent;
  return a ? a.claude === "on" || a.claude === "unverified" : null;
}
function saveAssist() {
  try { sessionStorage.setItem(AS_STORE, JSON.stringify({ convId: assist.convId, turns: assist.turns.slice(-40).map(({ status, ...t }) => t) })); } catch { /* storage full or blocked */ }
}
function loadAssist() {
  try { const s = JSON.parse(sessionStorage.getItem(AS_STORE) || "null"); if (s) { assist.convId = s.convId; assist.turns = s.turns || []; } } catch { /* ignore */ }
}

function renderAssistHead() {
  if (!state.summary) return;
  const a = state.summary.agent, ok = assistAvailable();
  $("#as-model").textContent = ok ? `Answers from Hunter's data with ${modelName(a.model)}` : "Needs Claude to answer";
  const inp = $("#as-input");
  inp.disabled = !ok && !assist.busy;
  $("#as-send").disabled = !ok && !assist.busy;
  inp.placeholder = ok ? "Ask about an incident, a CVE, or what to do next" : "Unavailable until Claude is set up";
}
function renderAssistCtx() {
  const id = assistContextId(), el = $("#as-ctx");
  if (!id) { el.hidden = true; return; }
  const inc = state.incidents.find((i) => i.id === id);
  el.hidden = false;
  el.innerHTML = `<span class="k">Talking about ${esc(id)}</span><span class="t">${esc(inc ? inc.title : "Selected incident")}</span>
    <button type="button" class="link" id="as-ctx-x">Remove</button>`;
  $("#as-ctx-x").addEventListener("click", () => { assist.dismissed = state.selected; assist.pinned = null; renderAssist(); });
}
function renderAssist() {
  if (!assist.open) return;
  renderAssistHead(); renderAssistCtx();
  const log = $("#as-log");
  const pinned = log.scrollHeight - log.scrollTop - log.clientHeight < 80;
  const ok = assistAvailable();
  if (!assist.turns.length) {
    const a = state.summary && state.summary.agent;
    if (ok === false) {
      const why = a.claude === "no_key" ? "Hunter was started without a working Anthropic API key."
        : a.claude === "off" ? "Claude is turned off for this run (--no-llm or CTI_LLM=off)." : `Claude is unavailable: ${a.claude_detail || "unknown reason"}.`;
      log.innerHTML = `<div class="as-empty"><p>${esc(why)} The assistant uses the same key as triage. Restart <b>server.py</b> from a terminal to enter a key, or set ANTHROPIC_API_KEY before starting it.</p></div>`;
      return;
    }
    const list = assistContextId() ? SUGGEST_INC : SUGGEST;
    log.innerHTML = `<div class="as-empty"><p>Ask about what Hunter is seeing, or have it draft a response plan. It looks up incidents, KEV deadlines and sources as it answers.</p>
      <ul class="as-suggest">${list.map((s) => `<li><button type="button" data-ask="${esc(s)}">${esc(s)}</button></li>`).join("")}</ul></div>`;
    return;
  }
  log.innerHTML = assist.turns.map((t, n) => {
    if (t.role === "user") return `<div class="msg user">${esc(t.text)}</div>`;
    const live = assist.busy && n === assist.turns.length - 1;
    const status = t.status ? `<p class="as-status"><i aria-hidden="true"></i>${esc(t.status)}…</p>` : "";
    const foot = !live && t.text ? `<div class="msg-foot"><span>${esc(t.model || "")}</span><button type="button" class="link" data-copy="${n}">Copy</button></div>` : "";
    return `<div class="msg bot">${md(t.text || "")}${status}${t.note ? `<p class="msg note">${esc(t.note)}</p>` : ""}${foot}</div>`
      + (t.error ? `<div class="msg err" role="alert">${esc(t.error)}</div>` : "");
  }).join("");
  if (pinned || assist.busy) log.scrollTop = log.scrollHeight;
}
let _asFrame = 0;
function scheduleAssistRender() { if (!_asFrame) _asFrame = requestAnimationFrame(() => { _asFrame = 0; renderAssist(); }); }

function setComposer() {
  const b = $("#as-send");
  b.textContent = assist.busy ? "Stop" : "Send";
  b.classList.toggle("stop", assist.busy);
  b.type = assist.busy ? "button" : "submit";
  renderAssistHead();
}
function relayoutCharts() { if (state.summary && state.view === "overview") { renderTimeline(state.summary.timeline); renderRibbon(); } }
function openAssist({ focus = true } = {}) {
  assist.open = true;
  $("#assist").hidden = false;
  document.body.classList.add("assist-open");
  $("#assist-toggle").setAttribute("aria-expanded", "true");
  localStorage.setItem("hunter-assist-open", "1");
  renderAssist(); relayoutCharts();
  if (focus) $("#as-input").focus();
}
function closeAssist() {
  assist.open = false;
  $("#assist").hidden = true;
  document.body.classList.remove("assist-open");
  $("#assist-toggle").setAttribute("aria-expanded", "false");
  localStorage.removeItem("hunter-assist-open");
  relayoutCharts(); $("#assist-toggle").focus();
}

async function sendAssist(text) {
  text = (text || "").trim();
  if (!text || assist.busy) return;
  const history = assist.turns.filter((t) => t.text && !t.error).map((t) => ({ role: t.role, text: t.text }));
  assist.turns.push({ role: "user", text });
  const bot = { role: "assistant", text: "", status: "Thinking", model: null };
  assist.turns.push(bot);
  assist.busy = true; assist.ctrl = new AbortController();
  $("#as-input").value = ""; autosize();
  setComposer(); renderAssist();
  try {
    const r = await fetch("/api/chat", {
      method: "POST", signal: assist.ctrl.signal,
      headers: { "X-CTI-Client": "dashboard", "Content-Type": "application/json" },
      body: JSON.stringify({ conversation_id: assist.convId, message: text, incident_id: assistContextId(), history }),
    });
    if (!r.ok) {
      let msg = `The assistant isn't available right now (${r.status}).`;
      try { msg = (await r.json()).error || msg; } catch { /* not JSON */ }
      throw new Error(msg);
    }
    const reader = r.body.getReader(), dec = new TextDecoder();
    let buf = "", afterTool = false;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let k;
      while ((k = buf.indexOf("\n\n")) >= 0) {
        const line = buf.slice(0, k).split("\n").find((l) => l.startsWith("data: "));
        buf = buf.slice(k + 2);
        if (!line) continue;
        const ev = JSON.parse(line.slice(6));
        if (ev.type === "start") { assist.convId = ev.conversation_id; bot.model = ev.model; }
        else if (ev.type === "model") { bot.model = ev.model; bot.status = `Switching to ${ev.model}`; }
        else if (ev.type === "text") {
          if (afterTool && bot.text && !bot.text.endsWith("\n")) bot.text += "\n\n";
          afterTool = false; bot.text += ev.text; bot.status = null;
        }
        else if (ev.type === "tool") { bot.status = ev.label; afterTool = true; }
        else if (ev.type === "notice") bot.note = ev.message;
        else if (ev.type === "done") bot.model = ev.model;
        else if (ev.type === "error") bot.error = ev.message;
        scheduleAssistRender();
      }
    }
  } catch (e) {
    if (e.name === "AbortError") bot.note = "Stopped.";
    else bot.error = e.message === "Failed to fetch" ? "Can't reach the Hunter server. Check that server.py is running." : e.message;
  } finally {
    bot.status = null; assist.busy = false; assist.ctrl = null;
    if (!bot.text && !bot.error && !bot.note) bot.note = "No answer came back. Try again.";
    saveAssist(); setComposer(); renderAssist();
  }
}
function autosize() { const t = $("#as-input"); t.style.height = "auto"; t.style.height = Math.min(t.scrollHeight, 168) + "px"; }

function initAssist() {
  loadAssist();
  $("#assist-toggle").addEventListener("click", () => (assist.open ? closeAssist() : openAssist()));
  $("#as-close").addEventListener("click", closeAssist);
  $("#as-new").addEventListener("click", () => {
    if (assist.ctrl) assist.ctrl.abort();
    assist.turns = []; assist.convId = null; saveAssist(); renderAssist(); $("#as-input").focus();
  });
  $("#as-form").addEventListener("submit", (e) => { e.preventDefault(); sendAssist($("#as-input").value); });
  $("#as-send").addEventListener("click", (e) => { if (assist.busy) { e.preventDefault(); assist.ctrl && assist.ctrl.abort(); } });
  const inp = $("#as-input");
  inp.addEventListener("input", autosize);
  inp.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); sendAssist(inp.value); }
  });
  $("#as-log").addEventListener("click", (e) => {
    const ref = e.target.closest(".inc-ref"), ask = e.target.closest("[data-ask]"), copy = e.target.closest("[data-copy]");
    if (ref) { goIncident(ref.dataset.inc); if (narrow.matches && matchMedia("(max-width: 1179px)").matches) closeAssist(); }
    else if (ask) sendAssist(ask.dataset.ask);
    else if (copy) { const t = assist.turns[+copy.dataset.copy]; navigator.clipboard.writeText(t.text).then(() => toast("Copied to clipboard"), () => toast("Couldn't copy")); }
  });
  $("#assist").addEventListener("keydown", (e) => { if (e.key === "Escape" && !document.body.classList.contains("drawer-open")) closeAssist(); });
  if (localStorage.getItem("hunter-assist-open") && !matchMedia("(max-width: 1179px)").matches) openAssist({ focus: false });
}

function modelList(a) {
  const ms = a.models || [];
  if (!ms.length) return `<span class="muted">Not listed yet</span>`;
  const note = a.models_source === "guess" ? `<span class="muted">The model list couldn't be read, so Hunter is trying current models in order.</span><br>` : "";
  return note + `<ol class="model-list">${ms.map((m) => `<li class="${m.unusable ? "off" : ""}">${esc(m.name)}${m.lifecycle === "deprecated" ? ` <span class="muted">(deprecated)</span>` : ""}${!m.structured ? ` <span class="muted">(JSON replies)</span>` : ""}${m.unusable ? `<br><span class="muted">Skipped for now: ${esc(m.unusable)}</span>` : ""}</li>`).join("")}</ol>`;
}

/* ---------------------------------------------------------------- routing */
function showView(view) {
  state.view = view;
  ["overview", "incidents", "sources"].forEach((v) => { $(`#view-${v}`).hidden = v !== view; });
  document.querySelectorAll(".tabs a").forEach((a) => (a.dataset.tab === view ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
  if (view !== "incidents") closeDrawer();
  if (assist.open) renderAssist();
  if (view === "overview" && state.summary) { renderTimeline(state.summary.timeline); renderRibbon(); }
}
function route() {
  const h = decodeURIComponent(location.hash.slice(1));
  if (h.startsWith("INC-")) { showView("incidents"); return openDetail(h); }
  if (h.startsWith("incidents")) {
    showView("incidents");
    const id = h.split("/")[1];
    if (id) return openDetail(id);
    if (!narrow.matches && !state.selected) { const first = $("#q-body tr[data-id]"); if (first) openDetail(first.dataset.id, { reveal: false }); }
    return;
  }
  showView(h === "sources" ? "sources" : "overview");
}

/* ---------------------------------------------------------------- wiring */
function init() {
  initSeen();
  renderLegend();
  $("#f-sev").innerHTML = SEVS.map((s) => `<button type="button" class="chip" aria-pressed="false" data-s="${s}"><span class="sev ${s}">${s}</span></button>`).join("");
  $("#f-sev").querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => {
    const s = c.dataset.s; state.sev.has(s) ? state.sev.delete(s) : state.sev.add(s); c.setAttribute("aria-pressed", state.sev.has(s)); renderQueue();
  }));
  let deb;
  $("#f-q").addEventListener("input", (e) => { clearTimeout(deb); deb = setTimeout(() => { state.q = e.target.value; renderQueue(); }, 150); });
  $("#f-cat").addEventListener("change", (e) => { state.cat = e.target.value; renderQueue(); });
  $("#f-status").addEventListener("change", (e) => { state.status = e.target.value; renderQueue(); });
  $("#f-new").addEventListener("change", (e) => { state.onlyNew = e.target.checked; renderQueue(); });
  $("#f-kev").addEventListener("change", (e) => { state.kevSoon = e.target.checked; renderQueue(); });
  $("#f-noise").addEventListener("change", (e) => { state.noise = e.target.checked; loadIncidents(false); });
  $("#clear-filters").addEventListener("click", () => { resetFilters(); syncFilterControls(); });
  $("#see-open").addEventListener("click", () => { resetFilters(); syncFilterControls(); });
  $("#mark-seen").addEventListener("click", markAllSeen);
  $("#window").addEventListener("change", (e) => { state.days = +e.target.value; state.lastRunId = undefined; refreshSummary(); });
  $("#run-now").addEventListener("click", async () => {
    $("#run-now").disabled = true;
    try { await api("/api/run", { method: "POST", body: "{}" }); toast("Checking all sources now"); } catch { toast("A check is already running"); }
    setTimeout(refreshSummary, 800);
  });
  $("#scrim").addEventListener("click", closeDrawer);
  addEventListener("keydown", (e) => { if (e.key === "Escape" && document.body.classList.contains("drawer-open")) closeDrawer(); });
  addEventListener("resize", () => { if (state.summary) { renderTimeline(state.summary.timeline); renderRibbon(); } });
  addEventListener("hashchange", route);
  narrow.addEventListener("change", () => { if (!narrow.matches) { document.body.classList.remove("drawer-open"); $("#scrim").hidden = true; } });
  setInterval(renderLive, 1000);
  // The header has no edge at rest; it gains one only once content scrolls beneath it.
  const bar = $(".appbar");
  addEventListener("scroll", () => bar.classList.toggle("scrolled", scrollY > 4), { passive: true });
  initAssist();
  route();
  refreshSummary().then(route);
}
init();
