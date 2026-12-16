"""Startup credential check for Claude (triage and the assistant).

At launch we make one free call (models.list) with whatever credentials the SDK can already
resolve: ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN or an `ant auth login` profile. If none work and
we're attached to a terminal, ask for an API key with hidden input. The key lives only in this
process's environment: it is never written to disk, logged or sent to the dashboard.
"""
from __future__ import annotations

import getpass
import logging
import os
import sys

from . import config, models

log = logging.getLogger("cti.credentials")

# Shown on the dashboard; never contains the key itself.
status = {"claude": "unknown", "detail": ""}


def _client():
    import anthropic
    return anthropic.Anthropic(max_retries=1, timeout=20)


def _probe() -> tuple[str, str]:
    """Check the credentials themselves. Returns (result, detail): ok | missing | rejected | offline | no_sdk."""
    try:
        import anthropic
    except ImportError:
        return "no_sdk", "the anthropic package is not installed"
    try:
        _client().models.list(limit=1)
        return "ok", ""
    except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as exc:
        return "rejected", f"credentials rejected ({exc.status_code})"
    except anthropic.APIConnectionError:
        return "offline", "couldn't reach api.anthropic.com to check credentials"
    except anthropic.APIStatusError as exc:
        return "offline", f"API returned {exc.status_code} while checking credentials"
    except TypeError:                            # SDK found no credentials at all
        return "missing", "no Anthropic credentials found"


def _enable() -> str:
    """List the models these credentials can use; triage and the assistant both draw from it."""
    try:
        found = models.discover(_client())
    except Exception as exc:                     # listing failed after a good probe: learn per request
        log.warning("couldn't list models (%s); trying current models in order", exc)
        models.use_guess()
        found = models.all_models()
    if not found:
        status.update(claude="unavailable", detail="these credentials can't see any Claude model")
        log.warning("Claude unavailable: %s", status["detail"])
        return "unavailable"
    best = found[0]
    rest = f"; {len(found) - 1} more model(s) to fall back on" if len(found) > 1 else ""
    status.update(claude="on", detail=f"{best.name} first{rest}")
    log.info("Claude enabled: %s (effort %s)", status["detail"], config.CLAUDE_EFFORT)
    return "on"


def _has_console() -> bool:
    """True only when someone can actually type a hidden key in."""
    if sys.stdin is None or not sys.stdin.isatty():
        return False
    if os.name == "nt":
        # Windows reports NUL as a tty, and getpass reads the console, not stdin; a scheduled task
        # or redirected start would hang. Require a real console input handle.
        try:
            import ctypes
            import msvcrt
            mode = ctypes.c_uint32()
            handle = msvcrt.get_osfhandle(sys.stdin.fileno())
            return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))
        except Exception:
            return False
    return True


def ensure_claude_credentials(prompt: bool = True) -> str:
    """Make sure Claude triage has working credentials, asking for a key if needed and allowed."""
    if config.LLM_ENABLED == "off":
        status.update(claude="off", detail="turned off (CTI_LLM=off or --no-llm)")
        return status["claude"]

    result, detail = _probe()
    if result == "ok":
        return _enable()
    if result in ("offline", "no_sdk"):
        # A new key wouldn't fix these; keep running on rules and let the worker retry.
        models.use_guess()
        status.update(claude="unavailable", detail=detail)
        log.warning("Claude triage unavailable: %s", detail)
        return "unavailable"

    if not (prompt and _has_console()):
        status.update(claude="no_key", detail="no working Anthropic credentials")
        log.warning("Claude triage off: %s. Set ANTHROPIC_API_KEY, run `ant auth login`, "
                    "or start the server from a terminal to enter a key.", detail)
        return "no_key"

    print()
    print("Claude triage needs Anthropic credentials (" + ("the saved ones were rejected" if result == "rejected" else "none found") + ").")
    print("Paste an API key from console.anthropic.com, or press Enter to run with rules-based triage only.")
    print("The key is kept in memory for this run only; it isn't saved anywhere.")
    for attempt in range(3):
        try:
            key = getpass.getpass("Anthropic API key: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            key = ""
        if not key:
            break
        if not key.startswith("sk-ant-"):
            print("That doesn't look like an Anthropic API key (they start with sk-ant-). Trying it anyway.")
        os.environ["ANTHROPIC_API_KEY"] = key
        result, detail = _probe()
        if result == "ok":
            outcome = _enable()
            if outcome == "on":
                print(f"Key accepted. {status['detail']}.\n")
            else:
                print(f"Key accepted, but {status['detail']}.\n")
            return outcome
        os.environ.pop("ANTHROPIC_API_KEY", None)
        if result == "offline":
            print(f"Couldn't check that key: {detail}. Using it anyway; the triage worker retries.")
            os.environ["ANTHROPIC_API_KEY"] = key
            models.use_guess()
            status.update(claude="unverified", detail=detail)
            return "unverified"
        print(f"That key didn't work ({detail}). {2 - attempt} attempt(s) left.")

    print("Continuing with rules-based triage only.\n")
    status.update(claude="no_key", detail="no API key entered at startup")
    log.warning("Claude triage off: no working API key entered at startup")
    return "no_key"
