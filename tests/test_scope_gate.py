"""Tool-level scope enforcement (c0mr4de/scope.py: block_tool_args/is_active_tool/
PASSIVE_TOOLS). This is the fix for a real gap found in this session: the MCP
server (mcp/gate.py) already fail-closed-blocked active tools against
out-of-scope hosts, but c0mr4de's OWN agent loop and hivemind only ever injected
scope as a soft prompt instruction (scope.brief()) with no code-level check - a
weak model could just ignore it. block_tool_args is the one check now wired into
every tool-dispatch call site (agent/loop.py, hivemind/orchestrator.py's
deterministic sweep, and - via the mcp/gate.py aliases below - the MCP server)."""
import c0mr4de.mcp.gate as gate
import c0mr4de.scope as scope


def setup_function():
    scope.clear_scope()


def teardown_function():
    scope.clear_scope()


def test_passive_tool_never_blocked_even_with_scope_set():
    scope.set_scope(in_scope=["allowed.test"])
    assert not scope.is_active_tool("consult_knowledge")
    assert scope.block_tool_args("consult_knowledge", {"url": "http://evil.test"}) is None


def test_active_tool_blocked_when_explicitly_out_of_scope():
    scope.set_scope(out_of_scope=["evil.test"])
    assert scope.is_active_tool("http_request")
    out = scope.block_tool_args("http_request", {"url": "http://evil.test/path"})
    assert out is not None and "OUT of scope" in out and "evil.test" in out


def test_active_tool_blocked_fail_closed_when_scope_set_and_host_not_listed():
    scope.set_scope(in_scope=["allowed.test"])
    out = scope.block_tool_args("http_request", {"url": "http://unknown.test"})
    assert out is not None and "fail-closed" in out


def test_active_tool_allowed_when_host_matches_in_scope():
    scope.set_scope(in_scope=["allowed.test"])
    assert scope.block_tool_args("http_request", {"target": "https://allowed.test/x"}) is None


def test_active_tool_allowed_when_no_scope_declared_at_all():
    # no scope set -> nothing is blocked, matching scope.check()'s own default
    assert scope.block_tool_args("http_request", {"url": "http://anything.test"}) is None


def test_block_checks_every_known_target_arg_key():
    scope.set_scope(out_of_scope=["evil.test"])
    for key in scope.TARGET_ARG_KEYS:
        assert scope.block_tool_args("some_tool", {key: "http://evil.test"}) is not None


def test_tool_with_no_target_args_is_never_blocked():
    scope.set_scope(out_of_scope=["evil.test"])
    assert scope.block_tool_args("http_request", {"method": "GET"}) is None


# ---- mcp/gate.py must still behave identically (backward-compat aliases) --------

def test_mcp_gate_aliases_delegate_to_shared_scope_logic():
    assert gate.PASSIVE is scope.PASSIVE_TOOLS
    assert gate.is_active("consult_knowledge") is False
    assert gate.is_active("http_request") is True
    scope.set_scope(out_of_scope=["evil.test"])
    assert gate.scope_block({"url": "http://evil.test"}) is not None
    assert gate.scope_block({"url": "http://fine.test"}) is None
