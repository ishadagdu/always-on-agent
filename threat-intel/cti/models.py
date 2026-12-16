"""Which Claude models these credentials can use, and how to call each of them.

At startup Hunter lists every model the key can see (Models API) and ranks them: most capable
line first (Mythos, Fable, Opus, Sonnet, Haiku), newest first within a line, deprecated models
last. Each model gets a request built from the capabilities the API reports for it (structured
outputs, effort levels, adaptive thinking, maximum output). Anything a model turns out not to
accept is learned at run time: when a 400 names an optional feature, that feature is dropped for
that model and the request is retried. Models without structured outputs get a JSON prompt instead.

A model that can't be used at all (not offered to the org, a workspace rate limit of 0, a
data-retention requirement) is set aside for UNUSABLE_RETRY_SECONDS and the next one takes over.
Triage and the assistant share this list, so a model one of them finds unusable is skipped by both.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from dataclasses import dataclass, field

from . import config

log = logging.getLogger("cti.models")

LINE_RANK = {"mythos": 5, "fable": 4, "opus": 3, "sonnet": 2, "haiku": 1}
EFFORTS = ["low", "medium", "high", "xhigh", "max"]
UNUSABLE_RETRY_SECONDS = 1800
# Used only when the Models API can't be reached at startup; capabilities are then learned per request.
OFFLINE_GUESS = ["claude-fable-5-2", "claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"]

# A 400 that mentions one of these words is about that optional feature; most specific first.
_FEATURE_WORDS = [
    ("eager", ("eager_input_streaming",)),
    ("fallbacks", ("fallback",)),
    ("structured", ("output_format", "output_config.format", "structured output", "json_schema")),
    ("effort", ("effort",)),
    ("thinking", ("thinking",)),
    ("max_tokens", ("max_tokens",)),
    ("cache", ("cache_control",)),
]


class LLMUnavailable(Exception):
    """Claude can't be used right now (credentials, network, sustained rate limiting)."""


class ModelUnavailable(LLMUnavailable):
    """This particular model can't be used; the next model in the list can be tried."""

    def __init__(self, msg: str, model: str | None = None):
        super().__init__(msg)
        self.model = model


@dataclass
class Model:
    id: str
    name: str
    line: str | None = None
    created: str = ""
    lifecycle: str = "active"
    max_tokens: int | None = None
    structured: bool | None = None       # None: not reported, try it and learn
    efforts: list[str] | None = None     # None: not reported; []: no effort control
    adaptive: bool | None = None
    dropped: set[str] = field(default_factory=set)
    unusable: str | None = None
    unusable_until: float = 0.0

    def public(self) -> dict:
        return {"id": self.id, "name": self.name, "line": self.line, "lifecycle": self.lifecycle,
                "structured": self.structured is not False and "structured" not in self.dropped,
                "unusable": self.unusable if self.unusable_until > time.time() else None}


_lock = threading.Lock()
_models: list[Model] = []
source = "none"          # "api" when the list came from the Models API, "guess" when offline


def _support(obj, *path) -> bool | None:
    try:
        for p in path:
            obj = getattr(obj, p)
        return bool(obj.supported) if hasattr(obj, "supported") else bool(obj)
    except AttributeError:
        return None


def _from_info(info) -> Model:
    caps = getattr(info, "capabilities", None)
    efforts = None
    if caps is not None:
        eff = caps.effort
        efforts = [e for e in EFFORTS if eff.supported and getattr(eff, e, None) is not None and getattr(eff, e).supported]
    return Model(
        id=info.id, name=info.display_name or info.id, line=getattr(info, "line", None),
        created=info.created_at.isoformat() if getattr(info, "created_at", None) else "",
        lifecycle=getattr(info, "lifecycle", "active") or "active",
        max_tokens=getattr(info, "max_tokens", None),
        structured=_support(caps, "structured_outputs") if caps is not None else None,
        efforts=efforts,
        adaptive=_support(caps, "thinking", "types", "adaptive") if caps is not None else None,
    )


def _rank(found: list[Model]) -> list[Model]:
    pinned = [config.CLAUDE_MODEL] if config.CLAUDE_MODEL != "auto" else []
    preferred = pinned + [m for m in config.CLAUDE_MODEL_CANDIDATES if m not in pinned]
    pos = {m: i for i, m in enumerate(preferred)}
    return sorted(found, key=lambda m: (
        0 if m.id in pos else 1, pos.get(m.id, 0),
        m.lifecycle != "active",
        -LINE_RANK.get(m.line or "", 0),
        _negate(m.created),
    ))


def _negate(iso: str) -> tuple:
    return tuple(-ord(c) for c in iso)          # newest first without parsing dates


def discover(client) -> list[Model]:
    """List and rank every model these credentials can call. Raises on API errors."""
    global source
    found = [_from_info(i) for i in client.models.list(limit=100)]
    found = [m for m in found if m.lifecycle != "retired"]
    # An explicitly pinned model that isn't listed is still tried first (it may be listed elsewhere).
    for pin in ([config.CLAUDE_MODEL] if config.CLAUDE_MODEL != "auto" else []):
        if pin not in {m.id for m in found}:
            found.append(Model(id=pin, name=pin))
    with _lock:
        _models[:] = _rank(found)
        source = "api"
    log.info("models available to these credentials, best first: %s", ", ".join(m.id for m in _models) or "none")
    return list(_models)


def use_guess() -> None:
    """When the Models API can't be reached: assume current models and learn as requests go."""
    global source
    ids = ([config.CLAUDE_MODEL] if config.CLAUDE_MODEL != "auto" else []) + config.CLAUDE_MODEL_CANDIDATES + OFFLINE_GUESS
    with _lock:
        _models[:] = [Model(id=i, name=i) for i in dict.fromkeys(ids)]
        source = "guess"


def all_models() -> list[Model]:
    with _lock:
        return list(_models)


def usable() -> list[Model]:
    now = time.time()
    with _lock:
        return [m for m in _models if m.unusable_until <= now]


def current() -> Model | None:
    u = usable()
    return u[0] if u else None


def get(model_id: str) -> Model | None:
    return next((m for m in all_models() if m.id == model_id), None)


def name_of(model_id: str | None) -> str | None:
    if not model_id:
        return None
    m = get(model_id)
    return m.name if m else model_id


def mark_unusable(model_id: str, reason: str) -> Model | None:
    """Set a model aside for a while; returns the model that takes over (or None)."""
    with _lock:
        m = next((x for x in _models if x.id == model_id), None)
        if m and m.unusable_until <= time.time():
            m.unusable, m.unusable_until = reason[:300], time.time() + UNUSABLE_RETRY_SECONDS
            log.warning("%s set aside for %d min: %s", model_id, UNUSABLE_RETRY_SECONDS // 60, reason)
    nxt = current()
    if nxt:
        log.info("Claude requests now go to %s", nxt.id)
    return nxt


# ------------------------------------------------------------------ requests
def effort_for(m: Model, want: str | None = None) -> str | None:
    want = want or config.CLAUDE_EFFORT
    if "effort" in m.dropped or m.efforts == []:
        return None
    if m.efforts is None:
        return want
    if want in m.efforts:
        return want
    lower = [e for e in m.efforts if EFFORTS.index(e) <= EFFORTS.index(want)] if want in EFFORTS else []
    return (lower or m.efforts)[-1 if lower else 0]


def max_tokens_for(m: Model, want: int) -> int:
    if "max_tokens" in m.dropped:
        return min(want, 4096)
    return min(want, m.max_tokens) if m.max_tokens else want


def uses_structured(m: Model) -> bool:
    return m.structured is not False and "structured" not in m.dropped


def build(m: Model, *, system: str, messages: list, max_tokens: int, schema=None, tools: list | None = None,
          effort: str | None = None) -> tuple[dict, set[str]]:
    """Request arguments for client.beta.messages.stream, and the optional features they use."""
    used: set[str] = set()
    kw: dict = {"model": m.id, "max_tokens": max_tokens_for(m, max_tokens), "messages": messages}
    if "cache" in m.dropped:
        kw["system"] = system
    else:
        kw["system"] = [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}]
        used.add("cache")
    if "max_tokens" not in m.dropped:
        used.add("max_tokens")
    if schema is not None and uses_structured(m):
        kw["output_format"] = schema
        used.add("structured")
    effort = effort_for(m, effort)
    if effort:
        kw["output_config"] = {"effort": effort}
        used.add("effort")
    if m.adaptive and "thinking" not in m.dropped:
        kw["thinking"] = {"type": "adaptive"}
        used.add("thinking")
    if "fallbacks" not in m.dropped:
        # Server-side fallback: a request a safety classifier declines is retried on a model that can answer.
        kw["betas"] = ["server-side-fallback-2026-07-01"]
        kw["fallbacks"] = "default"
        used.add("fallbacks")
    if tools:
        eager = "eager" not in m.dropped
        kw["tools"] = [{**t, "eager_input_streaming": True} if eager else t for t in tools]
        if eager:
            used.add("eager")
    return kw, used


def _rejected_feature(exc, used: set[str]) -> str | None:
    text = str(getattr(exc, "message", "") or exc).lower()
    for feat, words in _FEATURE_WORDS:
        if feat in used and any(w in text for w in words):
            return feat
    return None


def classify(exc, model: str) -> Exception:
    """Map an SDK error to LLMUnavailable (stop for now), ModelUnavailable (try the next model) or RuntimeError."""
    import anthropic as a
    if isinstance(exc, (a.AuthenticationError, a.PermissionDeniedError)):
        if isinstance(exc, a.PermissionDeniedError) and "model" in str(exc).lower():
            return ModelUnavailable(f"{model} isn't enabled for this organization or workspace", model)
        return LLMUnavailable(f"credentials rejected: {getattr(exc, 'message', exc)}")
    if isinstance(exc, a.NotFoundError):
        return ModelUnavailable(f"{model} isn't available to these credentials", model)
    if isinstance(exc, a.RateLimitError):
        # A workspace limit set to 0 for this model is configuration, not traffic: waiting never helps.
        m = re.search(r"configured in workspace (.+?) of 0 ", str(exc))
        if m:
            return ModelUnavailable(
                f"workspace {m.group(1)} allows 0 input tokens per minute for {model}; raise it in the Claude "
                f"Console (Settings > Workspaces > {m.group(1)} > Limits)", model)
        return LLMUnavailable(f"rate limited after retries: {getattr(exc, 'message', exc)}")
    if isinstance(exc, a.BadRequestError):
        text = str(exc).lower()
        if "retention" in text:
            return ModelUnavailable(f"{model} needs a data-retention setting this org lacks", model)
        if "model" in text and ("not supported" in text or "does not exist" in text or "invalid model" in text):
            return ModelUnavailable(f"{model} can't be used: {exc.message}", model)
        return RuntimeError(f"API error {exc.status_code}: {exc.message}")
    if isinstance(exc, a.APIStatusError):
        if exc.status_code in (500, 502, 503, 529):
            return LLMUnavailable(f"the API is overloaded or failing ({exc.status_code}); retrying later")
        return RuntimeError(f"API error {exc.status_code}: {exc.message}")
    if isinstance(exc, a.APIConnectionError):
        return LLMUnavailable(f"can't reach the Claude API: {exc}")
    if isinstance(exc, TypeError):           # no credential source resolved
        return LLMUnavailable(str(exc))
    return exc


def stream(client, m: Model, make_request, on_event=None):
    """Send a streamed request to model m, dropping optional features it rejects.

    make_request(m) -> (kwargs, used) is called again after each drop. on_event, if given,
    receives every stream event. Returns (final_message, used). Raises LLMUnavailable,
    ModelUnavailable or RuntimeError.
    """
    import anthropic as a
    for _ in range(len(_FEATURE_WORDS) + 1):
        kw, used = make_request(m)
        try:
            with client.beta.messages.stream(**kw) as s:
                if on_event:
                    for event in s:
                        on_event(event)
                return s.get_final_message(), used
        except a.BadRequestError as exc:
            feat = _rejected_feature(exc, used)
            if not feat:
                raise classify(exc, m.id) from exc
            m.dropped.add(feat)
            log.info("%s rejected %s; retrying without it (%s)", m.id, feat, exc.message)
        except Exception as exc:
            mapped = classify(exc, m.id)
            if mapped is exc:
                raise
            raise mapped from exc
    raise RuntimeError(f"{m.id} kept rejecting the request")
