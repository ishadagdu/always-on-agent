"""Headless agent runner.

    python run_agent.py --once           # one collection + triage cycle, then exit
    python run_agent.py                  # loop forever, one sweep every CTI_INTERVAL_SECONDS (default 5 min)
    python run_agent.py --sources        # show the parsed source list and feed endpoints
"""
from __future__ import annotations

import argparse
import json
import logging

from cti import agent, config, credentials, db
from cti.sources import load_sources


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--once", action="store_true")
    p.add_argument("--interval", type=int, default=config.INTERVAL_SECONDS)
    p.add_argument("--sources", action="store_true")
    p.add_argument("--no-llm", action="store_true", help="rules-based triage only")
    p.add_argument("--no-key-prompt", action="store_true", help="never ask for an API key at startup")
    args = p.parse_args()

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        handlers=[logging.StreamHandler(), logging.FileHandler(config.DATA_DIR / "agent.log", encoding="utf-8")],
    )
    if args.no_llm:
        config.LLM_ENABLED = "off"
    if args.sources:
        for s in load_sources():
            print(f"[{s.tier}] {s.name} ({s.homepage})")
            for f in s.feeds:
                print(f"    {f}")
        return
    db.init()
    claude_ok = credentials.ensure_claude_credentials(prompt=not args.no_key_prompt) in ("on", "unverified")
    if args.once:
        result = agent.run_cycle()
        if claude_ok:
            result["claude_triaged"] = agent.drain_claude()
        print(json.dumps(result, indent=2))
    else:
        if claude_ok:
            import threading
            threading.Thread(target=agent.claude_worker, daemon=True, name="cti-claude").start()
        agent.loop(args.interval)


if __name__ == "__main__":
    main()
