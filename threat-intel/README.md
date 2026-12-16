# Always-on Threat Intelligence Agent

Checks every source in [`../ctisources`](../ctisources) every 5 minutes and groups the same story across outlets into one incident. Each incident is enriched with CVE, KEV, EPSS, ATT&CK and IOC data, then triaged with severity, recommended actions and mitigations. Results appear in a dashboard that updates on its own.

```
 ctisources ──► collector ──► dedupe + cluster ──► enrich ──► triage ──► SQLite ──► dashboard
 (15 sources)   RSS/Atom,     same CVE or         NVD CVSS,   rules for    data/      Flask + vanilla JS,
                CISA KEV,     similar title       FIRST EPSS, every        cti.sqlite3 refreshes itself
                discovery     → one incident      CISA KEV,   incident,
                                                  IOC regex   then Claude
```

## Run it

```powershell
cd threat-intel
pip install -r requirements.txt
python server.py            # dashboard at http://127.0.0.1:8765; a check runs now, then every 5 minutes
```

At startup the agent checks for working Anthropic credentials: `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` or an `ant auth login` profile. It does this with one free API call. If none work and you started it from a terminal, it asks for an API key. The input is hidden, and the key is kept in memory for that run only: it is never written to disk or the log. Press Enter to skip; the agent then runs on rules-based triage only. To avoid the prompt on every start, save credentials once:

```powershell
ant auth login              # or: setx ANTHROPIC_API_KEY "sk-ant-..."  (then open a new terminal)
```

When there is no terminal to type into, for example under the scheduled task or with `--no-key-prompt`, the agent doesn't prompt. It logs a warning and runs on rules-based triage, and the dashboard rail says Claude triage is off. `--no-llm` turns Claude off and skips the check. (In Git Bash's mintty terminal Python can't read hidden input, so start it from PowerShell or Windows Terminal, or use `winpty python server.py`.)

To keep it running across reboots, register it as a Windows scheduled task that starts at logon and restarts on failure:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-windows-task.ps1
```

### Other entry points

| Command | What it does |
|---|---|
| `python run_agent.py --once` | One cycle, prints a JSON result. For cron, CI or Task Scheduler. |
| `python run_agent.py` | Headless loop, no dashboard. |
| `python run_agent.py --sources` | Shows how each line of `ctisources` was resolved to feeds. |
| `python server.py --no-agent` | Dashboard only, when the agent runs elsewhere. |

## How it works

**Sources.** `ctisources` is re-read on every check. Each numbered line becomes a source, and the section heading sets its tier (Government, Technology providers, News and blogs). Known homepages map to verified feeds in `cti/sources.py`. Any new homepage you add is handled by RSS auto-discovery, so no code change is needed. Notes:

* CISA contributes two feeds: the advisories RSS and the full KEV catalog. KEV entries added in the last 14 days become incidents of their own.
* huntress.com blocks non-browser clients, so its Feedburner mirror is used.
* Feeds are fetched with conditional requests (ETag / Last-Modified). An unchanged feed answers `304 Not Modified`, so 5-minute polling stays light on the publishers.
* A feed that fails 3 times in a row is retried every 30 minutes instead of on every check (`CTI_FAILING_FEED_RETRY_SECONDS`).

**Clustering.** Articles join an existing incident when they share a CVE (within 21 days) or share enough distinctive title terms (within 5 days). Roundups are kept from pulling unrelated stories together: anything with 6 or more CVEs, Patch Tuesday posts, and weekly recaps.

**Enrichment** (`cti/enrich.py`) is deterministic.

* **CVEs** get CVSS and CWE from NVD (throttled, cached), EPSS from FIRST, and KEV status, due date and ransomware use from CISA.
* **IOCs** are extracted only when they appear verbatim in the source text:
  * defanged domains and URLs (`evil[.]com`, `hxxps://`)
  * globally routable IPv4 addresses
  * MD5, SHA-1 and SHA-256 hashes
* The model never generates indicators.

**Triage** (`cti/triage.py`) runs in three steps.

1. **Rules engine, for every incident.** It assigns a category from keywords, then scores the incident. It adds points for KEV listing, CVSS, EPSS, zero-day or in-the-wild language, corroboration across sources, and government sources. It then fills in a playbook of actions and mitigations for that category, including KEV-required actions and due dates.
2. **Claude**, in a background worker that runs alongside the 5-minute checks, so a slow, thorough model never delays collection. Each check wakes the worker. It re-triages every rules-triaged incident, highest score first, 4 requests in parallel, until the queue is empty.
   * **Model choice (`cti/models.py`):** at startup Hunter lists every model your key can see and ranks them: Mythos, Fable, Opus, Sonnet, then Haiku, with the newest first in each line and deprecated models last. It starts with the best one.
     * **Building requests:** each request is built from what the Models API reports the model supports: structured outputs, effort levels, adaptive thinking and maximum output. If a model rejects an optional feature with a 400, Hunter drops that feature for that model and retries.
     * **Models without structured outputs:** these get the schema in the prompt, and their JSON reply is validated against it.
     * **Unusable models:** a model that can't be used is skipped for 30 minutes and the next one takes over. That covers models not enabled for your org, a workspace rate limit of 0, or a data-retention requirement. After 30 minutes Hunter tries the better model again, so raising a limit in the Console takes effect without a restart.
   * **Settings:** effort is `high`. Responses are streamed with structured outputs, and server-side refusal fallback is enabled.
   * **Stale results:** a Claude answer is discarded if a new article arrived while it was being written. The incident goes back in the queue.

    The model receives the article text, fetching the full page when the feed only has a teaser, plus the enrichment table. It returns:
   * a summary and a severity with rationale and confidence
   * actors, malware, affected products, sectors and regions
   * ATT&CK techniques
   * 4 to 8 actions, each with a timeframe and owner
   * mitigations, hunting ideas and open questions

   Article text is wrapped as untrusted data, so instructions embedded in a feed are not followed.
3. **Reconciliation.** Any incident with a KEV-listed CVE is raised to at least High. CVEs are limited to those actually found in the sources. Severity maps to priority P1 to P5.

When an incident receives a new article, it is triaged again.

**Dashboard: Hunter** (`static/`) is built for an analyst checking the current state of incidents. The header shows that it's live and counts down to the next check; **Check now** runs one immediately.

* **Overview:**
  * **Status line and tiles:** open critical and open high incidents, incidents unseen since your last visit, KEV patch deadlines due within 7 days (overdue ones flagged), and incidents under investigation. Each tile opens the incident list filtered to match.
  * **Needs attention:** the most urgent open incidents, each with its next recommended step, workflow status and KEV deadline.
  * **Incident status:** counts for New, Investigating, Mitigated and Closed, split by severity, plus how much Claude has analysed so far.
  * **Trends:** new incidents per day by severity, threat categories, and the latest updates.
* **Incidents:** a filterable list (open by default) with the detail beside it. The detail has the recommended actions as a checklist, mitigations, hunting ideas, a CVE table, threat context, IOCs (copy or CSV) and source links. Workflow status is saved on the server. "Unseen" is tracked per browser; **Mark all as seen** resets it.
* **Ask Hunter** (the button in the header, or **Ask Hunter** in an incident's detail): a chat panel beside the dashboard. It answers from Hunter's data, explains incidents in plain language, and drafts prioritised plans (now, within 24 hours, this week), each step with an owner.
  * **How it answers:** it looks things up with three read-only tools: the current situation, incident search, and full incident detail. Incident IDs in its replies open the incident.
  * **Context:** when an incident is open, questions like "this incident" refer to it.
  * **Models:** it uses the same key and model list as triage, so a model that triage finds unusable is skipped here too.
  * **Storage:** conversations are kept in server memory for 12 hours and in the browser tab's session storage. The assistant can't change incidents.
* **Sources & agent:** collection schedule, Claude model and queue, every model on your key (and any being skipped, with the reason), per-source health in plain language, and a check history with logs.
* The browser tab title shows the number of open critical incidents, and a notice appears when a check finds new ones.

## Configuration (environment variables)

| Variable | Default | |
|---|---|---|
| `CTI_INTERVAL_SECONDS` | `300` | Time between checks |
| `CTI_FAILING_FEED_RETRY_SECONDS` | `1800` | Retry interval for a feed that failed 3 times in a row |
| `CTI_LOOKBACK_DAYS` | `5` | How far back articles are ingested on the first run, and from long-history feeds |
| `CTI_KEV_LOOKBACK_DAYS` | `14` | KEV additions in this window become incidents |
| `CTI_MAX_LLM_TRIAGE` / `CTI_LLM_WORKERS` | `25` / `4` | Claude worker batch size and parallel requests |
| `CTI_CLAUDE_MODEL` | `auto` | `auto` ranks every model on the key; naming one model tries it first, with the rest as fallbacks |
| `CTI_CLAUDE_MODELS` | (empty) | Comma-separated models to put ahead of the automatic ranking |
| `CTI_ASSISTANT_EFFORT` / `CTI_ASSISTANT_MAX_TOKENS` | `high` / `16000` | Effort and output budget for each assistant reply |
| `CTI_CLAUDE_EFFORT` / `CTI_CLAUDE_MAX_TOKENS` | `high` / `32000` | Effort level (`low` to `max`) and output budget per incident |
| `CTI_LLM` | `auto` | Set to `off` for rules-based triage only |
| `NVD_API_KEY` | none | Raises the NVD rate limit from 5 to 50 requests per 30 seconds |
| `CTI_PORT` / `CTI_HOST` | `8765` / `127.0.0.1` | Dashboard bind address |

## Files

```
threat-intel/
  server.py            Flask API + dashboard + 5-minute check loop + Claude worker
  run_agent.py         headless CLI
  cti/sources.py       ctisources parser, feed map, discovery fallback
  cti/collector.py     RSS/Atom/KEV fetch + parse (defusedxml), full-text fetch
  cti/cluster.py       incident deduplication
  cti/enrich.py        CVE/IOC/ATT&CK extraction, NVD/EPSS/KEV intel
  cti/triage.py        rules engine, Claude engine, reconciliation
  cti/agent.py         check loop, Claude worker, run log, source health
  cti/credentials.py   startup key prompt and credential check
  cti/models.py        model discovery, ranking, per-model request building and fallback
  cti/assistant.py     Ask Hunter: system prompt, read-only tools, streamed tool loop
  static/              dashboard (no external JS/CSS dependencies)
  data/                SQLite DB + agent.log (git-ignored)
```
