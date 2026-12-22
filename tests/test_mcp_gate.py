"""MCP safety-gate tests. The gate is the whole security value of exposing an
offensive toolset over MCP, so these assert: passive tools pass freely, active tools
are scope-fail-closed, out-of-scope is always refused, approvals are single-use and
must match the exact call, and an armed window allows in-scope actions but never
out-of-scope ones.

Also covers this session's receipt upgrade: a pending approval used to be just an
opaque args-hash id - now it carries tool/target/action_class/expiry so an operator
reviewing it (CLI `mcp-approvals` or the Plugin Mode panel) sees WHAT it is and
WHERE it's going, not just a hash. Those tests use an isolated tmp_path workspace
(monkeypatched _DIR/_ARMED/_LOG) instead of the real one the guard()-level tests
below use via _reset(), so the two styles don't interfere with each other."""
import json

import c0mr4de.mcp.gate as g
from c0mr4de import scope


def _reset():
    scope.clear_scope()
    g.disarm()
    if g._DIR.exists():
        for p in g._DIR.glob("*.json"):
            p.unlink()


def test_active_vs_passive():
    assert not g.is_active("consult_knowledge")
    assert not g.is_active("cve_lookup")
    assert g.is_active("test_injection")
    assert g.is_active("http_request")
    assert g.is_active("some_new_unlisted_tool")   # fail-safe: unknown = active


def test_passive_always_allowed_even_out_of_scope():
    _reset()
    scope.set_scope(out_of_scope=["evil.com"])
    ok, _ = g.guard("consult_knowledge", {"query": "x"}, None)
    assert ok


def test_active_out_of_scope_always_blocked():
    _reset()
    scope.set_scope(in_scope=["target.com"], out_of_scope=["bank.com"])
    ok, why = g.guard("test_injection", {"url": "http://bank.com/x"}, None)
    assert not ok and "OUT of scope" in why


def test_active_fail_closed_on_unknown_host():
    _reset()
    scope.set_scope(in_scope=["target.com"])             # scope set, other hosts unknown
    ok, why = g.guard("nuclei_scan", {"target": "http://random.io"}, None)
    assert not ok and "fail-closed" in why


def test_active_in_scope_requires_approval_then_runs_once():
    _reset()
    scope.set_scope(in_scope=["target.com"])
    args = {"url": "http://target.com/item?id=1"}
    ok, why = g.guard("test_injection", args, None)      # no approval -> pending
    assert not ok and "approval" in why.lower()
    aid = [r["id"] for r in g.list_pending()][0]
    # cannot consume before approval
    ok, _ = g.guard("test_injection", args, aid)
    assert not ok
    # operator approves
    done, _ = g.approve(aid)
    assert done
    ok, _ = g.guard("test_injection", args, aid)         # now runs
    assert ok
    ok, why = g.guard("test_injection", args, aid)       # single-use: second time fails
    assert not ok and "used" in why.lower()


def test_approval_must_match_exact_call():
    _reset()
    scope.set_scope(in_scope=["target.com"])
    g.guard("test_injection", {"url": "http://target.com/a"}, None)
    aid = [r["id"] for r in g.list_pending()][0]
    g.approve(aid)
    # reuse the approval for a DIFFERENT url -> rejected
    ok, why = g.guard("test_injection", {"url": "http://target.com/b"}, aid)
    assert not ok and "match" in why.lower()


def test_armed_window_allows_in_scope_but_not_out():
    _reset()
    scope.set_scope(in_scope=["target.com"], out_of_scope=["bank.com"])
    g.arm(5)
    assert g.is_armed()
    ok, why = g.guard("test_injection", {"url": "http://target.com/x"}, None)
    assert ok and "armed" in why.lower()
    ok, _ = g.guard("test_injection", {"url": "http://bank.com/x"}, None)   # out-of-scope still blocked
    assert not ok
    g.disarm()
    assert not g.is_armed()


def test_disarm_restores_per_action_approval():
    _reset()
    scope.set_scope(in_scope=["target.com"])
    g.arm(5); g.disarm()
    ok, _ = g.guard("test_injection", {"url": "http://target.com/x"}, None)
    assert not ok   # back to requiring approval
    _reset()


# ---- receipt upgrade: tool/target/action_class/expiry, plus deny() ---------------

def _isolate(monkeypatch, tmp_path):
    monkeypatch.setattr(g, "_DIR", tmp_path)
    monkeypatch.setattr(g, "_ARMED", tmp_path / "_armed.json")
    monkeypatch.setattr(g, "_LOG", tmp_path / "_audit.log")


def test_action_class_known_tools_and_fallback():
    assert g.action_class("http_request") == "network_request"
    assert g.action_class("test_injection") == "exploit_attempt"
    assert g.action_class("browser_navigate") == "browser_action"
    assert g.action_class("some_brand_new_tool_nobody_classified") == "active_action"


def test_request_creates_a_full_receipt_not_just_a_hash(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    aid = g.request("http_request", {"url": "http://target.test/x"})
    rec = json.loads((tmp_path / f"{aid}.json").read_text(encoding="utf-8"))
    assert rec["tool"] == "http_request"
    assert rec["target"] == "http://target.test/x"
    assert rec["action_class"] == "network_request"
    assert rec["status"] == "pending"
    assert rec["expires_at"] > rec["created"]


def test_deny_marks_denied_and_removes_it_from_pending(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    aid = g.request("http_request", {"url": "http://target.test/x"})
    assert any(r["id"] == aid for r in g.list_pending())
    ok, msg = g.deny(aid)
    assert ok and "denied" in msg.lower()
    assert not any(r["id"] == aid for r in g.list_pending())


def test_deny_unknown_id_fails_cleanly(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    ok, msg = g.deny("not-a-real-id")
    assert not ok and "no pending approval" in msg


def test_deny_twice_fails_the_second_time(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    aid = g.request("http_request", {"url": "http://target.test/x"})
    g.deny(aid)
    ok, msg = g.deny(aid)
    assert not ok and "already denied" in msg


def test_a_denied_receipt_cannot_be_consumed(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    args = {"url": "http://target.test/x"}
    aid = g.request("http_request", args)
    g.deny(aid)
    ok, msg = g.consume(aid, "http_request", args)
    assert not ok and "denied" in msg


def test_approve_then_consume_still_works_after_the_receipt_upgrade(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    args = {"url": "http://target.test/x"}
    aid = g.request("http_request", args)
    ok, _ = g.approve(aid)
    assert ok
    ok, msg = g.consume(aid, "http_request", args)
    assert ok, msg
    # single-use: a second consume of the same id fails
    ok2, msg2 = g.consume(aid, "http_request", args)
    assert not ok2 and "already used" in msg2
