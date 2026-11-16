"""studio.llm.chat streaming: parsing, retries and spend accounting (no network)."""
import json

import pytest

from studio import llm


class FakeResp:
    def __init__(self, status=200, lines=(), ctype="text/event-stream", text=""):
        self.status_code, self._lines, self.text = status, list(lines), text
        self.headers = {"content-type": ctype}

    def read(self):
        return self.text

    def iter_lines(self):
        yield from self._lines

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def sse(*chunks, done=True):
    out = [f"data: {json.dumps(c)}" for c in chunks]
    return out + (["data: [DONE]"] if done else [])


OK = sse({"choices": [{"delta": {"content": "hel"}}]},
         {"choices": [{"delta": {"content": "lo"}, "finish_reason": "stop"}]},
         {"choices": [], "usage": {"prompt_tokens": 5, "completion_tokens": 2, "cost": 0.0123}})


@pytest.fixture
def env(monkeypatch):
    spent, calls = [], []
    monkeypatch.setattr(llm, "_check_budget", lambda *a, **k: calls.append("budget"))
    monkeypatch.setattr(llm.db, "add_spend", lambda pid, kind, cost, meta: spent.append((cost, meta["cost_source"])))
    monkeypatch.setattr(llm.db, "event", lambda *a, **k: None)
    monkeypatch.setattr(llm, "secret", lambda name: "k")
    monkeypatch.setattr(llm.time, "sleep", lambda s: None)

    def run(*responses, **kw):
        seq = list(responses)
        monkeypatch.setattr(llm.httpx, "stream", lambda *a, **k: seq.pop(0))
        return llm.chat([{"role": "user", "content": "x" * 400}], model="m", project_id="p", role="r",
                        max_tokens=1000, **kw)
    return run, spent, calls


def test_happy_path_uses_litellm_cost(env):
    run, spent, calls = env
    assert run(FakeResp(lines=OK)) == "hello"
    assert spent == [(0.0123, "litellm")] and calls == ["budget"]


def test_524_retried_with_estimate_and_budget_rechecked(env):
    run, spent, calls = env
    assert run(FakeResp(status=524), FakeResp(lines=OK)) == "hello"
    assert [s for _, s in spent] == ["estimate-on-524", "litellm"] and spent[0][0] > 0
    assert calls == ["budget", "budget"]


def test_502_also_records_estimate(env):
    run, spent, _ = env
    run(FakeResp(status=502), FakeResp(lines=OK))
    assert spent[0][1] == "estimate-on-502"


def test_4xx_not_retried(env):
    run, spent, calls = env
    with pytest.raises(RuntimeError, match="HTTP 401"):
        run(FakeResp(status=401, text="nope"), FakeResp(lines=OK))
    assert spent == [] and calls == ["budget"]


def test_non_sse_200_is_retried_not_empty_success(env):
    run, spent, _ = env
    assert run(FakeResp(ctype="application/json", text="{}"), FakeResp(lines=OK)) == "hello"
    assert [s for _, s in spent] == ["litellm"]


def test_truncated_stream_retried_and_charged(env):
    run, spent, _ = env
    cut = sse({"choices": [{"delta": {"content": "partial"}}]}, done=False)
    assert run(FakeResp(lines=cut), FakeResp(lines=OK)) == "hello"
    assert [s for _, s in spent] == ["estimate-partial-stream", "litellm"]


def test_non_dict_chunk_and_error_chunk_retried(env):
    run, spent, _ = env
    assert run(FakeResp(lines=["data: 42"]), FakeResp(lines=sse({"error": {"message": "boom"}})),
               FakeResp(lines=OK)) == "hello"


def test_all_attempts_fail(env):
    run, spent, calls = env
    with pytest.raises(RuntimeError, match="failed after retries"):
        run(*[FakeResp(status=524) for _ in range(4)])
    assert len(spent) == 4 and len(calls) == 4


# ---------------------------------------------------------------- thinking budget (2026-11-16)
LENGTH_EMPTY = sse({"choices": [{"delta": {"thinking_blocks": [{"thinking": "..."}]}}]},
                   {"choices": [{"delta": {}, "finish_reason": "length"}]},
                   {"choices": [], "usage": {"prompt_tokens": 5, "completion_tokens": 1000, "cost": 0.24,
                                             "completion_tokens_details": {"reasoning_tokens": 1000}}})


@pytest.fixture
def capture(monkeypatch):
    spent, bodies, urls, events = [], [], [], []
    monkeypatch.setattr(llm, "_check_budget", lambda *a, **k: None)
    monkeypatch.setattr(llm.db, "add_spend", lambda pid, kind, cost, meta: spent.append(meta))
    monkeypatch.setattr(llm.db, "event", lambda pid, kind, msg, **k: events.append(msg))
    monkeypatch.setattr(llm, "secret", lambda name: "k")
    monkeypatch.setattr(llm.time, "sleep", lambda s: None)

    def run(*responses, model="anthropic/m", **kw):
        seq = list(responses)

        def fake(method, url, json=None, **k):
            bodies.append(json)
            urls.append(url)
            return seq.pop(0)
        monkeypatch.setattr(llm.httpx, "stream", fake)
        return llm.chat([{"role": "user", "content": "x"}], model=model, project_id="p", role="designer",
                        max_tokens=1000, **kw)
    return run, spent, bodies, urls, events


def test_effort_and_internal_endpoint_sent(capture, monkeypatch):
    run, spent, bodies, urls, _ = capture
    import dataclasses
    monkeypatch.setattr(llm, "S", dataclasses.replace(llm.S, litellm_api_base="http://litellm-fleet.platform-control.svc:4000"))
    assert run(FakeResp(lines=OK), effort="high") == "hello"
    assert bodies[0]["reasoning_effort"] == "high" and bodies[0]["max_tokens"] == 1000
    assert urls[0] == "http://litellm-fleet.platform-control.svc:4000/v1/chat/completions"
    assert spent[0]["finish"] == "stop" and spent[0]["effort"] == "high"


def test_thinking_exhausts_budget_escalates_not_resends(capture):
    """p20261116-2523ac: three identical requests all spent max_tokens thinking. Now: one escalation."""
    run, spent, bodies, _, events = capture
    assert run(FakeResp(lines=LENGTH_EMPTY), FakeResp(lines=OK), effort="high") == "hello"
    assert [(b["max_tokens"], b["reasoning_effort"]) for b in bodies] == [(1000, "high"), (2000, "medium")]
    assert spent[0]["finish"] == "length" and spent[0]["thinking"] == 1000  # the wasted call is still charged
    assert "max_tokens" in events[0]


def test_truncated_twice_falls_back_to_other_tier(capture):
    run, _, bodies, _, _ = capture
    top, mid = llm.S.model_top, llm.S.model_mid
    assert run(FakeResp(lines=LENGTH_EMPTY), FakeResp(lines=LENGTH_EMPTY), FakeResp(lines=OK), model=top) == "hello"
    assert [b["model"] for b in bodies] == [top, top, mid]


def test_transport_failure_skips_to_fallback_then_raises_typed(capture):
    run, _, bodies, _, _ = capture
    top, mid = llm.S.model_top, llm.S.model_mid
    with pytest.raises(llm.ModelUnavailable):
        run(*[FakeResp(status=529) for _ in range(8)], model=top)
    assert [b["model"] for b in bodies] == [top] * 4 + [mid] * 4  # no same-model re-escalation


def test_no_fallback_when_disabled(capture):
    run, _, bodies, _, _ = capture
    with pytest.raises(llm.ModelUnavailable):
        run(FakeResp(lines=LENGTH_EMPTY), FakeResp(lines=LENGTH_EMPTY), model=llm.S.model_top, fallback=False)
    assert len(bodies) == 2


def test_empty_stop_reply_is_a_transport_retry(capture):
    run, _, bodies, _, _ = capture
    empty = sse({"choices": [{"delta": {}, "finish_reason": "stop"}]})
    assert run(FakeResp(lines=empty), FakeResp(lines=OK)) == "hello"
    assert bodies[0]["max_tokens"] == bodies[1]["max_tokens"] == 1000


def test_failed_attempt_estimate_is_bounded(capture):
    run, spent, _, _, _ = capture
    # direct: a 64k call that 5xxs is charged at most EST_FAILED_OUT_CAP output tokens
    assert llm._estimate_cost([{"content": "x"}], min(64000, llm.EST_FAILED_OUT_CAP)) <= 0.31


def test_budget_refusal_stops_escalation(capture, monkeypatch):
    run, _, bodies, _, _ = capture
    checks = []

    def budget(pid, reserve=0.0):
        checks.append(reserve)
        if len(checks) > 1:
            raise llm.BudgetExceeded("project model budget reached")
    monkeypatch.setattr(llm, "_check_budget", budget)
    with pytest.raises(llm.BudgetExceeded):
        run(FakeResp(lines=LENGTH_EMPTY), FakeResp(lines=OK), model=llm.S.model_top)
    assert len(bodies) == 1 and checks[1] > checks[0] > 0  # reserve grows with the escalated budget


def test_effort_only_sent_to_anthropic_and_attackers_do_not_fall_back(capture):
    run, _, bodies, _, _ = capture
    run(FakeResp(lines=OK), model="codex/gpt-6.1-sol")
    assert "reasoning_effort" not in bodies[0]
    run(FakeResp(lines=OK), model="anthropic/claude-x")
    assert bodies[1]["reasoning_effort"] == "medium"


def test_attackers_pass_fallback_false(monkeypatch):
    from studio import roles
    seen = {}
    monkeypatch.setattr(roles.llm, "chat_json", lambda *a, **k: seen.update(k) or {})
    roles.attack("p", "anthropic/claude-sonnet-5-5", "bundle", "a")
    assert seen["fallback"] is False


def test_trailing_slash_base(capture, monkeypatch):
    import dataclasses
    run, _, _, urls, _ = capture
    monkeypatch.setattr(llm, "S", dataclasses.replace(llm.S, litellm_api_base="http://gw:4000/"))
    run(FakeResp(lines=OK))
    assert urls[0] == "http://gw:4000/v1/chat/completions"
