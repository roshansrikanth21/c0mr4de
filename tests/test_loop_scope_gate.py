"""The agent loop must enforce scope at the code level, not just via the
scope.brief() prompt text it injects - a weak/adversarial model can ignore
prose. block_tool_args (c0mr4de/scope.py) is checked before every tool.run(),
for every registered tool name (fail-safe default: unknown tools are active)."""
import pytest

import c0mr4de.agent.loop as loopmod
import c0mr4de.scope as scope
from c0mr4de.agent.backends import LLMResponse, ToolCall
from c0mr4de.agent.loop import AgentLoop
from c0mr4de.tools.base import Tool, ToolRegistry


class FakeBackend:
    name = "fake"

    def __init__(self, scripted):
        self.scripted = list(scripted)
        self.i = 0

    def generate(self, system, messages, tools):
        r = self.scripted[min(self.i, len(self.scripted) - 1)]
        self.i += 1
        return r

    def format_turn(self, response, tool_results):
        msgs = [{"role": "assistant", "content": response.text or "(tool call)"}]
        for call, res in tool_results:
            msgs.append({"role": "user", "content": f"[{call.name}] {res}"})
        return msgs


@pytest.fixture(autouse=True)
def _no_rag_and_clean_scope(monkeypatch):
    monkeypatch.setattr(loopmod, "consult_knowledge", lambda *a, **k: "")
    scope.clear_scope()
    yield
    scope.clear_scope()


def test_out_of_scope_tool_call_is_blocked_and_the_tool_never_runs():
    scope.set_scope(out_of_scope=["evil.test"])
    calls = []
    reg = ToolRegistry()
    reg.register(Tool(name="http_request", description="", parameters={"type": "object", "properties": {}},
                      fn=lambda **k: calls.append(k) or "should never see this"))
    scripted = [
        LLMResponse("", [ToolCall("1", "http_request", {"url": "http://evil.test/x"})]),
        LLMResponse("done", []),
    ]
    out = AgentLoop(backend=FakeBackend(scripted), tools=reg, max_steps=4, verbose=False).run("test it")
    assert calls == []                         # the real tool fn never executed
    assert "done" in out                       # the loop still completes normally


def test_in_scope_tool_call_runs_normally():
    scope.set_scope(in_scope=["allowed.test"])
    calls = []
    reg = ToolRegistry()
    reg.register(Tool(name="http_request", description="", parameters={"type": "object", "properties": {}},
                      fn=lambda **k: calls.append(k) or "200 OK"))
    scripted = [
        LLMResponse("", [ToolCall("1", "http_request", {"url": "http://allowed.test/x"})]),
        LLMResponse("done", []),
    ]
    AgentLoop(backend=FakeBackend(scripted), tools=reg, max_steps=4, verbose=False).run("test it")
    assert len(calls) == 1                     # the real tool fn DID execute


def test_passive_tool_runs_even_when_out_of_scope_host_is_mentioned():
    # consult_knowledge etc. take no target-host arg in practice, but even if a
    # weak model stuffs a URL into some other field, a PASSIVE tool is never gated.
    scope.set_scope(out_of_scope=["evil.test"])
    calls = []
    reg = ToolRegistry()
    reg.register(Tool(name="consult_knowledge", description="", parameters={"type": "object", "properties": {}},
                      fn=lambda **k: calls.append(k) or "some knowledge"))
    scripted = [
        LLMResponse("", [ToolCall("1", "consult_knowledge", {"url": "http://evil.test"})]),
        LLMResponse("done", []),
    ]
    AgentLoop(backend=FakeBackend(scripted), tools=reg, max_steps=4, verbose=False).run("test it")
    assert len(calls) == 1
