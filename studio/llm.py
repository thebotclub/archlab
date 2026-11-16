"""Model calls through litellm (archlab-studio key: own budget + rate limits, never Bot FP models).
Every call is metered to the project; a call is refused before it is made if the project or the
monthly model envelope is exhausted."""
import json
import re
import time

import httpx

from . import db
from .config import S, secret


class BudgetExceeded(RuntimeError):
    pass


# Conservative per-million-token fallback (USD) used only when litellm omits its cost header; it
# over-estimates on purpose so a missing header can never let spend slip past the caps (review M12).
FALLBACK_IN_PER_M, FALLBACK_OUT_PER_M = 15.0, 75.0


def check_budget(project_id: str | None, reserve: float = 0.0) -> None:
    """Refuse before spending if the project or the monthly envelope can't cover `reserve` more."""
    if db.month_spend("llm") + reserve >= S.month_llm_cap_usd:
        raise BudgetExceeded(f"monthly model envelope ${S.month_llm_cap_usd:.0f} reached")
    if project_id:
        p = db.project(project_id)
        if p and db.project_spend(project_id, "llm") + reserve >= float(p["llm_budget_usd"]):
            raise BudgetExceeded(f"project model budget ${p['llm_budget_usd']} reached")


_check_budget = check_budget


RETRY_STATUS = (429, 500, 502, 503, 504, 520, 522, 524, 529)
# statuses where the upstream model call may have run (and been billed) without us getting the reply
MAYBE_BILLED = (500, 502, 503, 504, 520, 522, 524, 529)
CALL_DEADLINE_S = 900  # wall clock per attempt; read timeouts alone let a trickling stream run forever


class _Retry(Exception):
    pass


class _Truncated(Exception):
    """The reply hit max_tokens (finish_reason=length). Hidden thinking counts against max_tokens, so a
    long think can leave no visible content at all (p20261116-2523ac). Resending the same request
    cannot help; the caller escalates instead."""


class ModelUnavailable(RuntimeError):
    """No usable reply after transport retries, budget escalation and the fallback model. Workflow
    code treats this as recoverable (park / return to the gate), never as a reason to seal ERROR."""


EFFORTS = ("low", "medium", "high")
MAX_TOKENS_CEILING = 64000
# a failed attempt is charged as if it produced at most this many output tokens: enough to stay
# conservative, small enough that a flaky upstream cannot invent a project's budget away (PR #13 review)
EST_FAILED_OUT_CAP = 4000
# budget headroom required before an attempt: a typical large reply, not the 32k/64k ceiling (reserving
# the ceiling refused calls from ~$35 of a $40 project budget; PR #13 review 2)
EST_RESERVE_OUT = 8000


def _lower(effort: str) -> str:
    return EFFORTS[max(0, EFFORTS.index(effort) - 1)] if effort in EFFORTS else "low"


def _fallback_model(model: str) -> str | None:
    if model == S.model_top:
        return S.model_mid
    if model == S.model_mid:
        return S.model_top
    return None


def _estimate_cost(messages: list[dict], out_tokens: int) -> float:
    """Conservative cost when litellm reports none (chars/4 for input; caller picks the output count)."""
    in_tokens = sum(len(str(m.get("content") or "")) for m in messages) // 4
    return round(in_tokens / 1e6 * FALLBACK_IN_PER_M + out_tokens / 1e6 * FALLBACK_OUT_PER_M, 4)


def chat(messages: list[dict], *, model: str, project_id: str | None, role: str,
         max_tokens: int = 8000, temperature: float | None = None, json_mode: bool = False,
         timeout: float = 300, effort: str = "medium", fallback: bool = True) -> str:
    """Streamed completion with an explicit thinking level (`effort` -> reasoning_effort). `max_tokens`
    covers thinking AND the visible reply. A truncated reply is retried once with twice the budget and
    one level less thinking, then (if `fallback`) on the other model tier; transport failures go
    straight to the fallback. Raises ModelUnavailable when nothing usable came back."""
    max_tokens = min(max_tokens, MAX_TOKENS_CEILING)
    tries = [(model, max_tokens, effort), (model, min(2 * max_tokens, MAX_TOKENS_CEILING), _lower(effort))]
    fb = _fallback_model(model) if fallback else None
    if fb:
        tries.append((fb, min(2 * max_tokens, MAX_TOKENS_CEILING), _lower(effort)))
    last, i = None, 0
    while i < len(tries):
        m, mt, eff = tries[i]
        try:
            return _chat_once(messages, model=m, project_id=project_id, role=role, max_tokens=mt, effort=eff,
                              temperature=temperature, json_mode=json_mode, timeout=timeout)
        except _Truncated as e:
            last, kind = f"{m}: {e}", "truncated"
            i += 1
        except ModelUnavailable as e:  # transport retries exhausted: same model again will not help
            last, kind = f"{m}: {e}", "unavailable"
            i = next((j for j in range(i + 1, len(tries)) if tries[j][0] != m), len(tries))
        nxt = (f"retrying on {tries[i][0]} with max_tokens={tries[i][1]}, effort={tries[i][2]}"
               if i < len(tries) else "no tries left")
        db.event(project_id, "warn", f"model call ({role}) on {m} failed ({str(last)[:160]}); {nxt}", stage=None,
                 data={"llm_failure": kind, "model": m, "role": role})
    raise ModelUnavailable(f"model call failed after retries ({role}, {model}): {last}")


def _chat_once(messages: list[dict], *, model: str, project_id: str | None, role: str, max_tokens: int,
               effort: str, temperature: float | None, json_mode: bool, timeout: float) -> str:
    """One model/budget combination with transport retries. Streaming keeps bytes flowing (thinking
    streams too); cost comes from the final chunk's usage.cost (litellm include_usage)."""
    body: dict = {"model": model, "messages": messages, "max_tokens": max_tokens,
                  "stream": True, "stream_options": {"include_usage": True}}
    if model.startswith("anthropic/"):  # probed 2026-11-16: controls thinking there; other providers unchanged
        body["reasoning_effort"] = effort
    if temperature is not None:
        body["temperature"] = temperature
    if json_mode:
        body["response_format"] = {"type": "json_object"}
    headers = {"Authorization": f"Bearer {secret('ARCHLAB_LITELLM_KEY')}"}
    last = None
    for attempt in range(4):
        # re-checked per attempt (failed attempts record estimated spend), with headroom for this
        # attempt's worst case so one large call cannot overshoot the project budget
        _check_budget(project_id, reserve=_estimate_cost(messages, min(max_tokens, EST_RESERVE_OUT)))
        parts: list[str] = []
        usage: dict = {}
        started = finished = False
        reason = None
        deadline = time.monotonic() + CALL_DEADLINE_S
        try:
            with httpx.stream("POST", f"{S.litellm_api_base.rstrip('/')}/v1/chat/completions", json=body, headers=headers,
                              timeout=httpx.Timeout(timeout, connect=30)) as r:
                if r.status_code in RETRY_STATUS:
                    r.read()
                    if r.status_code in MAYBE_BILLED:
                        db.add_spend(project_id, "llm", _estimate_cost(messages, min(max_tokens, EST_FAILED_OUT_CAP)),
                                     {"model": model, "role": role, "cost_source": f"estimate-on-{r.status_code}",
                                      "attempt": attempt})
                    raise _Retry(f"HTTP {r.status_code}: {r.text[:200]}")
                if r.status_code >= 400:  # other 4xx: not retryable (bad request, auth, budget)
                    r.read()
                    raise RuntimeError(f"model call refused ({role}, {model}): HTTP {r.status_code}: {r.text[:300]}")
                if "text/event-stream" not in r.headers.get("content-type", ""):
                    r.read()
                    raise _Retry(f"expected an SSE stream, got {r.headers.get('content-type')!r}: {r.text[:200]}")
                started = True
                for line in r.iter_lines():
                    if time.monotonic() > deadline:
                        raise _Retry(f"stream exceeded {CALL_DEADLINE_S}s wall clock")
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        finished = True
                        break
                    chunk = json.loads(data)
                    if not isinstance(chunk, dict):
                        raise _Retry(f"unexpected stream chunk: {data[:200]}")
                    if chunk.get("error"):
                        raise _Retry(f"stream error: {str(chunk['error'])[:200]}")
                    if chunk.get("usage"):
                        usage = chunk["usage"]
                    for ch in chunk.get("choices") or []:
                        if ch.get("finish_reason"):
                            finished, reason = True, ch["finish_reason"]
                        piece = (ch.get("delta") or {}).get("content")
                        if piece:
                            parts.append(piece)
            if not finished:
                raise _Retry("stream ended without a finish marker")
            if not parts and reason != "length":
                raise _Retry(f"empty reply (finish_reason={reason})")
        except (_Retry, httpx.HTTPError, json.JSONDecodeError) as e:
            last = str(e)
            if started:  # broken/partial stream: charge litellm's figure if it arrived, else a conservative estimate
                # nothing received yet does not mean nothing generated: charge >= 1/4 of max_tokens
                est_out = max(len("".join(parts)) // 3, min(max_tokens // 4, EST_FAILED_OUT_CAP))
                cost = (float(usage["cost"]) if usage.get("cost") is not None
                        else _estimate_cost(messages, est_out))
                db.add_spend(project_id, "llm", cost, {"model": model, "role": role,
                             "cost_source": "litellm-partial" if usage.get("cost") is not None
                             else "estimate-partial-stream", "attempt": attempt})
            time.sleep(10 * (attempt + 1))
            continue
        if usage.get("cost") is not None:
            cost, source = float(usage["cost"]), "litellm"
        else:
            cost = round((usage.get("prompt_tokens") or 0) / 1e6 * FALLBACK_IN_PER_M
                         + (usage.get("completion_tokens") or max_tokens) / 1e6 * FALLBACK_OUT_PER_M, 4)
            source = "fallback-estimate"
            db.event(project_id, "warn", f"litellm returned no cost for {model}; recorded a conservative "
                     f"estimate ${cost:.4f}", stage=None)
        thinking = (usage.get("completion_tokens_details") or {}).get("reasoning_tokens")
        db.add_spend(project_id, "llm", cost, {"model": model, "role": role, "cost_source": source,
                                               "in": usage.get("prompt_tokens"), "out": usage.get("completion_tokens"),
                                               "thinking": thinking, "finish": reason,
                                               "effort": body.get("reasoning_effort"),
                                               "max_tokens": max_tokens})
        if reason == "length":
            raise _Truncated(f"reply hit max_tokens={max_tokens} (thinking {thinking} tokens, "
                             f"{len(''.join(parts))} visible chars)")
        return "".join(parts)
    raise ModelUnavailable(f"model call failed after retries ({role}, {model}): {last}")


def extract_json(text: str) -> dict:
    """Parse the first JSON object in a reply (tolerates ```json fences and prose around it)."""
    t = text.strip()
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", t, re.S)
    if m:
        t = m.group(1)
    start = t.find("{")
    if start < 0:
        raise ValueError("no JSON object in reply")
    depth, in_str, esc = 0, False, False
    for i, ch in enumerate(t[start:], start):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return json.loads(t[start:i + 1])
    raise ValueError("unterminated JSON object in reply")


def chat_json(system: str, user: str, *, model: str, project_id: str | None, role: str,
              max_tokens: int = 8000, retries: int = 2, effort: str = "medium", fallback: bool = True) -> dict:
    msgs = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    err = None
    for _ in range(retries + 1):
        text = chat(msgs, model=model, project_id=project_id, role=role, max_tokens=max_tokens, effort=effort,
                    fallback=fallback)
        try:
            return extract_json(text)
        except (ValueError, json.JSONDecodeError) as e:
            err = e
            msgs = msgs + [{"role": "assistant", "content": text[:4000]},
                           {"role": "user", "content": f"That was not one valid JSON object ({e}). Reply with only the JSON object."}]
    raise ValueError(f"{role}: no valid JSON after retries: {err}")
