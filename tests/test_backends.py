"""OpenAICompatibleBackend must survive a transient per-minute rate limit.

A real benchmark run exposed this: a single Groq free-tier 429 ("Rate limit
reached ... tokens per minute (TPM): Limit 8000 ... Please try again in 1.83s")
crashed a whole exploit pass mid-run because the backend propagated the error
instead of waiting the ~2s and retrying. The TPM bucket refills in seconds, so
a standalone backend waits it out and retries IN PLACE. A member of a
RotatingBackend must NOT retry in place - there, a 429 fails forward to the
next free provider, which is the entire point of rotation.
"""
from types import SimpleNamespace

import pytest

from c0mr4de.agent import backends as b
from c0mr4de.agent.backends import OpenAICompatibleBackend, build_backend

_GROQ_429 = (
    "Error code: 429 - {'error': {'message': 'Rate limit reached for model "
    "`openai/gpt-oss-120b` in organization `org_x` service tier `on_demand` on "
    "tokens per minute (TPM): Limit 8000, Used 3341, Requested 4903. Please try "
    "again in 1.83s.', 'type': 'tokens', 'code': 'rate_limit_exceeded'}}"
)


def _ok_response(text="done"):
    msg = SimpleNamespace(content=text, tool_calls=[])
    choice = SimpleNamespace(message=msg, finish_reason="stop")
    usage = SimpleNamespace(prompt_tokens=10, completion_tokens=3)
    return SimpleNamespace(choices=[choice], usage=usage)


class _FakeCompletions:
    def __init__(self, fail_times, exc):
        self.fail_times = fail_times
        self.exc = exc
        self.calls = 0

    def create(self, **_kw):
        self.calls += 1
        if self.calls <= self.fail_times:
            raise self.exc
        return _ok_response()


def _make_backend(fail_times, exc, retry_rate_limit=True):
    # Build without __init__ so no real OpenAI client / network is created;
    # inject a scripted fake client instead.
    be = OpenAICompatibleBackend.__new__(OpenAICompatibleBackend)
    be.model = "openai/gpt-oss-120b"
    be.name = "openai-compat:test"
    be._retry_rate_limit = retry_rate_limit
    be._client = SimpleNamespace(chat=SimpleNamespace(completions=_FakeCompletions(fail_times, exc)))
    return be


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    slept = []
    monkeypatch.setattr(b.time, "sleep", lambda s: slept.append(s))
    return slept


def test_wait_honors_provider_hint():
    # "try again in 1.83s" -> 1.83 + 0.5s cushion
    assert b._rate_limit_wait_seconds(Exception(_GROQ_429), 1) == pytest.approx(2.33)


def test_wait_falls_back_to_exponential_without_hint():
    assert b._rate_limit_wait_seconds(Exception("429 too many requests"), 1) == 2.0
    assert b._rate_limit_wait_seconds(Exception("429"), 3) == 8.0
    assert b._rate_limit_wait_seconds(Exception("429"), 9) == 30.0  # capped


def test_transient_429_is_waited_out_and_retried(_no_sleep):
    be = _make_backend(fail_times=2, exc=Exception(_GROQ_429))
    resp = be.generate("sys", [{"role": "user", "content": "go"}])
    assert resp.text == "done"
    assert be._client.chat.completions.calls == 3  # 2 failures + 1 success
    assert _no_sleep == [2.33, 2.33]  # waited the hinted window each time


def test_429_gives_up_after_max_retries(_no_sleep):
    be = _make_backend(fail_times=99, exc=Exception(_GROQ_429))
    with pytest.raises(Exception):
        be.generate("sys", [{"role": "user", "content": "go"}])
    assert be._client.chat.completions.calls == b._RL_MAX_RETRIES + 1  # initial + N retries


def test_rotating_member_does_not_retry_in_place(_no_sleep):
    be = _make_backend(fail_times=1, exc=Exception(_GROQ_429), retry_rate_limit=False)
    with pytest.raises(Exception):
        be.generate("sys", [{"role": "user", "content": "go"}])
    assert be._client.chat.completions.calls == 1  # raised immediately
    assert _no_sleep == []  # never waited


def test_non_rate_limit_error_is_not_retried(_no_sleep):
    be = _make_backend(fail_times=1, exc=ValueError("boom unrelated"))
    with pytest.raises(ValueError):
        be.generate("sys", [{"role": "user", "content": "go"}])
    assert be._client.chat.completions.calls == 1
    assert _no_sleep == []


def test_build_backend_disables_in_place_retry_for_rotating_members():
    cfg = {
        "type": "rotating",
        "chain": [
            {"type": "openai_compatible", "model": "m1", "base_url": "http://x", "api_key": "k"},
            {"type": "openai_compatible", "model": "m2", "base_url": "http://y", "api_key": "k"},
        ],
    }
    rot = build_backend(cfg)
    assert all(m._retry_rate_limit is False for m in rot._backends)


def test_build_backend_standalone_keeps_retry_on():
    cfg = {"type": "openai_compatible", "model": "m", "base_url": "http://x", "api_key": "k"}
    assert build_backend(cfg)._retry_rate_limit is True


def test_hinted_wait_parses_minutes_and_hours():
    assert b._hinted_wait("Please try again in 21m28.656s.") == pytest.approx(1288.656)
    assert b._hinted_wait("try again in 1h2m3s") == pytest.approx(3723.0)
    assert b._hinted_wait("try again in 1.83s") == pytest.approx(1.83)
    assert b._hinted_wait("no hint here") is None


def test_daily_quota_is_long_and_not_retried():
    tpd = Exception("Error code: 429 - Rate limit reached on tokens per day (TPD): Limit 200000. "
                    "Please try again in 21m28.656s.")
    tpm = Exception("Error code: 429 - Rate limit reached on tokens per minute (TPM). Please try again in 1.83s.")
    assert b._is_long_quota(tpd) is True
    assert b._is_long_quota(tpm) is False


def test_thought_signature_is_echoed_back_in_next_turn():
    """Gemini's OpenAI-compat layer 400s unless each tool call's
    extra_content (thought_signature) is sent back on the next request."""
    from c0mr4de.agent.backends import ToolCall, LLMResponse, OpenAICompatibleBackend
    sig = {"google": {"thought_signature": "abc"}}
    call = ToolCall(id="c1", name="http_request", arguments={"url": "x"}, extra=sig)
    msgs = OpenAICompatibleBackend.format_turn(None, LLMResponse(text="", tool_calls=[call]), [(call, "ok")])
    assert msgs[0]["tool_calls"][0]["extra_content"] == sig
    plain = ToolCall(id="c2", name="t", arguments={})
    msgs = OpenAICompatibleBackend.format_turn(None, LLMResponse(text="", tool_calls=[plain]), [(plain, "ok")])
    assert "extra_content" not in msgs[0]["tool_calls"][0]


def test_overloaded_503_is_retryable():
    from c0mr4de.agent.backends import _is_rate_limit
    assert _is_rate_limit(Exception("Error code: 503 - This model is currently experiencing high demand"))
    assert not _is_rate_limit(Exception("Error code: 400 - bad request"))
