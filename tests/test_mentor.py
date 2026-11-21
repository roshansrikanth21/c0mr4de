"""Mentor/companion tools - explain_run()/list_recent_sessions() read back a real
chat's stored event log (web/chats.py) so the 'mentor' role can teach from what
actually happened, not a guess. No network: seeds fixture chats on disk via the
real chats module (monkeypatched to a tmp_path workspace)."""
import c0mr4de.tools.mentor as M
import c0mr4de.web.chats as chats


def _seed_chat(monkeypatch, tmp_path):
    monkeypatch.setattr(chats, "CHATS", tmp_path)
    doc = chats.new_chat(role="bug_bounty")
    chats.append_turn(doc["id"], "user", "pentest http://x.test")
    events = [
        {"kind": "thought", "data": {"step": 1, "text": "Probing for IDOR on /api/order/{id}"}},
        {"kind": "tool_call", "data": {"name": "http_request", "arguments": {"url": "http://x.test/api/order/5"}}},
        {"kind": "tool_result", "data": {"name": "http_request", "result": "200 OK, order belongs to another user"}},
    ]
    chats.append_turn(doc["id"], "summary", "Confirmed IDOR on /api/order/{id}.", events)
    return doc["id"]


def test_explain_run_formats_real_events(monkeypatch, tmp_path):
    cid = _seed_chat(monkeypatch, tmp_path)
    out = M.explain_run(cid, question="why did you try that endpoint?")
    assert "pentest http://x.test" in out
    assert "Probing for IDOR" in out
    assert "http_request" in out and "another user" in out
    assert "why did you try that endpoint?" in out


def test_explain_run_unknown_chat_id_says_so(monkeypatch, tmp_path):
    monkeypatch.setattr(chats, "CHATS", tmp_path)
    out = M.explain_run("not-a-real-id")
    assert "No session found" in out and "list_recent_sessions" in out


def test_list_recent_sessions_excludes_mentor_chats(monkeypatch, tmp_path):
    monkeypatch.setattr(chats, "CHATS", tmp_path)
    chats.new_chat(role="bug_bounty")
    chats.new_chat(role="mentor")
    out = M.list_recent_sessions()
    assert "bug_bounty" in out
    assert "mentor" not in out


def test_list_recent_sessions_empty():
    import json
    from pathlib import Path
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        orig = chats.CHATS
        chats.CHATS = Path(d)
        try:
            assert M.list_recent_sessions() == "No sessions yet."
        finally:
            chats.CHATS = orig


def test_registered():
    from c0mr4de.tools import build_default_registry
    reg = build_default_registry()
    assert reg.get("explain_run") and reg.get("list_recent_sessions")


def test_mentor_role_scopes_to_explain_tools():
    from c0mr4de import roles
    from c0mr4de.tools import build_default_registry

    registry = roles.filter_registry(build_default_registry(), "mentor")
    assert "explain_run" in registry.names()
    assert "list_recent_sessions" in registry.names()
    assert "http_request" not in registry.names()   # mentor explains, never runs offensive tools
    # operator-engagement always-on tools are excluded - they'd just distract a weak model
    for name in ("worklog", "ask_operator", "write_report", "make_poc", "verify_finding"):
        assert name not in registry.names()
    assert "read_file" in registry.names()           # but the harmless always-on ones stay
    assert "consult_knowledge" in registry.names()
