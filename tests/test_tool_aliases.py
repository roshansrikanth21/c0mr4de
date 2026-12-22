"""Central tool-argument aliases (tools/base.py ARG_ALIASES + Tool.normalize_args).

Models keep calling tools with a near-miss argument name - most visibly
fuzz_param(url=...) when the function wants url_with_fuzz, which used to come
back as a TOOL ERROR and silently drop the model's payloads. Normalization is
central (Tool.run), and both dispatch sites (agent loop, MCP server) normalize
BEFORE the scope gate so it judges exactly what the tool will receive.
No test here sends network traffic: HTTP helpers are faked and tool fns spied."""
import asyncio
import dataclasses
import inspect

import pytest

import c0mr4de.agent.loop as loopmod
import c0mr4de.scope as scope
import c0mr4de.tools.fuzz as fuzz
from c0mr4de.agent.backends import LLMResponse, ToolCall
from c0mr4de.agent.loop import AgentLoop
from c0mr4de.tools import build_default_registry, recon, web
from c0mr4de.tools.base import ARG_ALIASES, Tool, ToolRegistry

TARGET_GROUP, PARAM_GROUP = ARG_ALIASES


def _spy_tool(name="t", props=("url_with_fuzz",)):
    calls = []
    tool = Tool(name=name, description="", fn=lambda **k: calls.append(k) or "ok",
                parameters={"type": "object", "properties": {p: {"type": "string"} for p in props}})
    return tool, calls


def _all_tools():
    """Every tool, UNWRAPPED (the result cache wraps fns in **kwargs, which would
    hide their real signature). include_recon=False skips the Docker probe; the
    Docker tools are added from their modules - schemas are only read, never run."""
    from unittest import mock
    from c0mr4de.tools import cache
    with mock.patch.object(cache, "maybe_wrap", lambda t: t):
        reg = build_default_registry(include_recon=False)
    return list(reg._tools.values()) + list(recon.TOOLS) + list(web.DOCKER_TOOLS)


@pytest.fixture(autouse=True)
def _clean_scope():
    scope.clear_scope()
    yield
    scope.clear_scope()


# ---------- the reported bug, end to end through the real registry ----------

@pytest.mark.parametrize("alias", ["url", "base_url", "endpoint", "target"])
def test_fuzz_param_accepts_url_aliases(monkeypatch, alias):
    seen = []
    monkeypatch.setattr(fuzz, "_probe", lambda c, u: seen.append(u) or (404, 0))
    tool = build_default_registry(include_recon=False).get("fuzz_param")
    out = tool.run(**{alias: "http://t.test/v?file=FUZZ"})
    assert "TOOL ERROR" not in out
    assert out.startswith(f"fuzzed {len(fuzz._FILES)} values into FUZZ.")
    assert "http://t.test/v?file=secret_flag.txt" in seen


def test_fuzz_param_canonical_name_still_works(monkeypatch):
    monkeypatch.setattr(fuzz, "_probe", lambda c, u: (404, 0))
    out = build_default_registry(include_recon=False).get("fuzz_param").run(url_with_fuzz="http://t.test/?f=FUZZ")
    assert out.startswith("fuzzed ")


@pytest.mark.parametrize("name", ["test_injection", "make_poc"])
def test_parameter_alias_maps_to_param(name):
    real = build_default_registry(include_recon=False).get(name)
    calls = []
    tool = dataclasses.replace(real, fn=lambda **k: calls.append(k) or "ok")
    assert tool.run(endpoint="http://t.test/x", parameter="id") == "ok"
    assert calls == [{"url": "http://t.test/x", "param": "id"}]


# ---------- normalize_args rules ----------

def test_alias_renamed_to_declared_name():
    tool, _ = _spy_tool(props=("url_with_fuzz", "wordlist"))
    assert tool.normalize_args({"url": "u", "wordlist": "files"}) == {"url_with_fuzz": "u", "wordlist": "files"}


def test_canonical_wins_and_extra_aliases_dropped():
    tool, _ = _spy_tool()
    assert tool.normalize_args({"url": "a", "url_with_fuzz": "b", "endpoint": "c"}) == {"url_with_fuzz": "b"}


def test_first_alias_in_group_order_wins_without_canonical():
    tool, _ = _spy_tool(props=("base_url",))
    assert tool.normalize_args({"endpoint": "e", "url": "u"}) == {"base_url": "u"}


def test_declared_property_is_never_renamed():
    # a tool that declares `url` keeps it, even though `url` is an alias elsewhere
    tool, _ = _spy_tool(props=("url",))
    assert tool.normalize_args({"url": "u"}) == {"url": "u"}


def test_tool_without_group_property_is_untouched():
    tool, _ = _spy_tool(props=("domain",))
    args = {"url": "http://x", "parameter": "p"}
    assert tool.normalize_args(args) == args


def test_ambiguous_group_is_left_alone():
    tool, _ = _spy_tool(props=("url", "base_url"))
    assert tool.normalize_args({"target": "t"}) == {"target": "t"}


def test_input_not_mutated_and_idempotent():
    tool, _ = _spy_tool(props=("url", "param"))
    args = {"target": "t", "parameter": "p", "other": 1}
    once = tool.normalize_args(args)
    assert args == {"target": "t", "parameter": "p", "other": 1}
    assert once == {"url": "t", "param": "p", "other": 1}
    assert tool.normalize_args(once) == once


def test_none_and_missing_properties_are_safe():
    tool = Tool(name="x", description="", parameters={}, fn=lambda **k: "ok")
    assert tool.normalize_args(None) == {}
    assert tool.normalize_args({"url": "u"}) == {"url": "u"}


def test_unknown_kwargs_are_not_dropped():
    tool, calls = _spy_tool()
    tool.run(url="u", max_bytes=10)
    assert calls == [{"url_with_fuzz": "u", "max_bytes": 10}]


def test_cache_key_uses_canonical_names(monkeypatch):
    from c0mr4de.tools import cache
    monkeypatch.setitem(cache.CACHEABLE, "spy_cached", 600)
    monkeypatch.setattr(cache, "_enabled", lambda: True)
    cache.clear()
    tool, calls = _spy_tool(name="spy_cached", props=("url",))
    wrapped = cache.maybe_wrap(tool)
    wrapped.run(url="http://a.test")
    wrapped.run(target="http://a.test")
    assert len(calls) == 1        # second call is a cache hit under the canonical key
    cache.clear()


# ---------- audit over every real tool ----------

_TOOLS = _all_tools()


def test_audit_covers_all_tools():
    assert len(_TOOLS) >= 79


@pytest.mark.parametrize("tool", _TOOLS, ids=lambda t: t.name)
def test_schema_matches_signature(tool):
    """A schema property the function can't accept is the same class of bug as
    fuzz_param(url=...): the model is told one name and the fn wants another."""
    sig = inspect.signature(getattr(tool.fn, "__wrapped__", tool.fn))
    params = sig.parameters
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return
    props = set((tool.parameters or {}).get("properties") or {})
    assert props <= set(params), f"{tool.name}: schema names {props - set(params)} not in fn signature"


@pytest.mark.parametrize("tool", _TOOLS, ids=lambda t: t.name)
def test_every_alias_resolves_to_canonical(tool):
    props = (tool.parameters or {}).get("properties") or {}
    for group in ARG_ALIASES:
        declared = [m for m in group if m in props]
        assert len(declared) <= 1, f"{tool.name} declares several of {group}: aliasing would be ambiguous"
        if not declared:
            continue
        for alias in group:
            assert tool.normalize_args({alias: "v"}) == {declared[0]: "v"}


def test_target_aliases_are_all_scope_checked():
    """Invariant: a future alias must never open a way around the scope gate."""
    assert set(TARGET_GROUP) <= set(scope.TARGET_ARG_KEYS)


# ---------- agent loop ----------

class FakeBackend:
    name = "fake"

    def __init__(self, scripted):
        self.scripted, self.i = list(scripted), 0

    def generate(self, system, messages, tools):
        r = self.scripted[min(self.i, len(self.scripted) - 1)]
        self.i += 1
        return r

    def format_turn(self, response, tool_results):
        return [{"role": "assistant", "content": response.text or "(tool call)"}] + [
            {"role": "user", "content": f"[{c.name}] {r}"} for c, r in tool_results]


def _run_loop(monkeypatch, tool, arguments):
    monkeypatch.setattr(loopmod, "consult_knowledge", lambda *a, **k: "")
    reg = ToolRegistry()
    reg.register(tool)
    call = ToolCall("1", tool.name, arguments)
    AgentLoop(backend=FakeBackend([LLMResponse("", [call]), LLMResponse("done", [])]),
              tools=reg, max_steps=4, verbose=False).run("go")
    return call


def test_loop_passes_alias_under_canonical_name(monkeypatch):
    scope.set_scope(in_scope=["t.test"])
    tool, calls = _spy_tool(name="fuzz_param")
    call = _run_loop(monkeypatch, tool, {"url": "http://t.test/?f=FUZZ"})
    assert calls == [{"url_with_fuzz": "http://t.test/?f=FUZZ"}]
    assert call.arguments == {"url": "http://t.test/?f=FUZZ"}   # echoed to provider verbatim


def test_loop_blocks_out_of_scope_host_sent_via_alias(monkeypatch):
    scope.set_scope(in_scope=["t.test"], out_of_scope=["evil.test"])
    tool, calls = _spy_tool(name="test_injection", props=("url", "param"))
    _run_loop(monkeypatch, tool, {"endpoint": "http://evil.test/x", "parameter": "id"})
    assert calls == []


def test_loop_gate_judges_normalized_args(monkeypatch):
    seen = []
    monkeypatch.setattr(scope, "block_tool_args", lambda name, args: seen.append(dict(args)) or None)
    tool, _ = _spy_tool(name="fuzz_param")
    _run_loop(monkeypatch, tool, {"url": "http://t.test/?f=FUZZ"})
    assert seen == [{"url_with_fuzz": "http://t.test/?f=FUZZ"}]


# ---------- MCP server ----------

def _mcp_call(monkeypatch, tool, arguments, guard):
    pytest.importorskip("mcp")
    import mcp.types as types
    import c0mr4de.mcp.server as srv
    reg = ToolRegistry()
    reg.register(tool)
    monkeypatch.setattr(srv, "build_default_registry", lambda *a, **k: reg)
    monkeypatch.setattr(srv.gate, "guard", guard)
    server = srv.build_server()
    handler = server.request_handlers[types.CallToolRequest]
    req = types.CallToolRequest(method="tools/call",
                                params=types.CallToolRequestParams(name=tool.name, arguments=arguments))
    return asyncio.run(handler(req))


def test_mcp_normalizes_before_gate_and_run(monkeypatch):
    gate_seen = []
    tool, calls = _spy_tool(name="fuzz_param")
    _mcp_call(monkeypatch, tool, {"url": "http://t.test/?f=FUZZ", "approval_id": "abc"},
              lambda name, args, aid: (gate_seen.append((dict(args), aid)) or (True, "ok")))
    assert gate_seen == [({"url_with_fuzz": "http://t.test/?f=FUZZ"}, "abc")]
    assert calls == [{"url_with_fuzz": "http://t.test/?f=FUZZ"}]


def test_mcp_gate_refusal_stops_aliased_call(monkeypatch):
    tool, calls = _spy_tool(name="fuzz_param")
    _mcp_call(monkeypatch, tool, {"endpoint": "http://evil.test/?f=FUZZ"},
              lambda name, args, aid: (False, "BLOCKED"))
    assert calls == []
