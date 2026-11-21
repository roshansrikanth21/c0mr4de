"""web/chats.py tests, focused on all_user_inputs() - the data source for the
composer's ghost-text suggestions (web/static/index.html). Monkeypatches
chats.CHATS to a tmp_path so this never touches a real workspace."""
import c0mr4de.web.chats as chats


def test_all_user_inputs_dedupes_and_orders_most_recent_first(monkeypatch, tmp_path):
    monkeypatch.setattr(chats, "CHATS", tmp_path)
    a = chats.new_chat(role="general")
    chats.append_turn(a["id"], "user", "pentest http://x.test")
    chats.append_turn(a["id"], "summary", "did a thing")
    chats.append_turn(a["id"], "user", "pentest http://x.test")   # duplicate - should not repeat
    b = chats.new_chat(role="general")
    chats.append_turn(b["id"], "user", "recon example.com")

    out = chats.all_user_inputs()
    assert out.count("pentest http://x.test") == 1
    assert "recon example.com" in out
    # most recently updated chat (b) should come first
    assert out.index("recon example.com") < out.index("pentest http://x.test")


def test_all_user_inputs_role_filter_scopes_by_chat_role(monkeypatch, tmp_path):
    monkeypatch.setattr(chats, "CHATS", tmp_path)
    a = chats.new_chat(role="general")
    chats.append_turn(a["id"], "user", "pentest http://x.test")
    m = chats.new_chat(role="mentor")
    chats.append_turn(m["id"], "user", "why did you try that endpoint?")

    main_only = chats.all_user_inputs(lambda r: r != "mentor")
    assert "pentest http://x.test" in main_only
    assert "why did you try that endpoint?" not in main_only

    companion_only = chats.all_user_inputs(lambda r: r == "mentor")
    assert "why did you try that endpoint?" in companion_only
    assert "pentest http://x.test" not in companion_only


def test_all_user_inputs_respects_limit(monkeypatch, tmp_path):
    monkeypatch.setattr(chats, "CHATS", tmp_path)
    for i in range(5):
        c = chats.new_chat(role="general")
        chats.append_turn(c["id"], "user", f"task {i}")
    out = chats.all_user_inputs(limit=3)
    assert len(out) == 3


def test_all_user_inputs_empty_workspace(monkeypatch, tmp_path):
    monkeypatch.setattr(chats, "CHATS", tmp_path)
    assert chats.all_user_inputs() == []
