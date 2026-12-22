"""Tests for the web UI's system/setup endpoints.

/system reports what's configured and what's missing (model reachability, keys,
tools) plus where c0mr4de works; /reveal opens one of those paths in the OS file
explorer and MUST refuse anything outside the workspace/repo. subprocess.Popen is
patched so no real Explorer window opens during the test run."""
from fastapi.testclient import TestClient

import c0mr4de.web.app as webapp
from c0mr4de.agent.backends import LLMResponse

client = TestClient(webapp.app)


def test_system_shape():
    r = client.get("/system")
    assert r.status_code == 200
    d = r.json()
    assert set(d) >= {"checks", "summary", "paths", "active_model", "reachable"}
    # summary counts partition the checks exactly
    s = d["summary"]
    assert s["ok"] + s["warn"] + s["error"] == len(d["checks"])
    for c in d["checks"]:
        assert c["level"] in ("ok", "warn", "error")
        assert c["label"] and "detail" in c
        # anything not OK must tell the operator how to fix it
        if c["level"] != "ok":
            assert c.get("todo")
    for k in ("workspace", "repo", "config"):
        assert d["paths"][k]


def test_system_active_model_check_first():
    # the active-model check is always the first row so the blocking issue is on top
    checks = client.get("/system").json()["checks"]
    assert checks[0]["label"].startswith("Active model")


def test_reveal_rejects_outside_workspace(monkeypatch):
    called = []
    monkeypatch.setattr(webapp.subprocess, "Popen", lambda *a, **k: called.append(a))
    j = client.post("/reveal", json={"path": "C:/Windows/System32"}).json()
    assert "error" in j and "outside" in j["error"]
    assert not called  # never shells out for a rejected path


def test_reveal_rejects_missing_path(monkeypatch):
    called = []
    monkeypatch.setattr(webapp.subprocess, "Popen", lambda *a, **k: called.append(a))
    target = str(webapp.WORKSPACE / "definitely_not_here_xyz.md")
    j = client.post("/reveal", json={"path": target}).json()
    assert j.get("error") == "path not found"
    assert not called


def test_reveal_opens_workspace(monkeypatch):
    called = []
    monkeypatch.setattr(webapp.subprocess, "Popen", lambda *a, **k: called.append(a))
    webapp.WORKSPACE.mkdir(parents=True, exist_ok=True)
    j = client.post("/reveal", json={"path": str(webapp.WORKSPACE)}).json()
    assert j.get("ok") is True
    assert called  # shelled out exactly once to the explorer


def test_reveal_relative_path_resolves_under_workspace(monkeypatch):
    # a bare filename is resolved against WORKSPACE (how the reports "open" button calls it)
    monkeypatch.setattr(webapp.subprocess, "Popen", lambda *a, **k: None)
    webapp.WORKSPACE.mkdir(parents=True, exist_ok=True)
    f = webapp.WORKSPACE / "report-xyztest.md"
    f.write_text("# test", encoding="utf-8")
    try:
        j = client.post("/reveal", json={"path": "report-xyztest.md"}).json()
        assert j.get("ok") is True
    finally:
        f.unlink(missing_ok=True)


def test_surface_latest_none_when_empty(monkeypatch, tmp_path):
    monkeypatch.setattr(webapp, "WORKSPACE", tmp_path)
    j = client.get("/surface/latest").json()
    assert j == {"graph": None}


def test_surface_latest_returns_newest_file(monkeypatch, tmp_path):
    monkeypatch.setattr(webapp, "WORKSPACE", tmp_path)
    d = tmp_path / "surface"
    d.mkdir()
    (d / "older.html").write_text("<html>old</html>", encoding="utf-8")
    newer = d / "newer.html"
    newer.write_text("<html>new</html>", encoding="utf-8")
    import os
    import time
    now = time.time()
    os.utime(d / "older.html", (now - 100, now - 100))
    os.utime(newer, (now, now))
    j = client.get("/surface/latest").json()
    assert j == {"graph": "/surface-files/newer.html"}


def test_agent_sys_prompt_adds_teach_addendum_only_when_asked():
    plain = webapp._agent_sys_prompt("general", teach=False)
    taught = webapp._agent_sys_prompt("general", teach=True)
    assert "Teaching Mode is ON" not in plain
    assert "Teaching Mode is ON" in taught
    assert taught.startswith(plain)  # addendum is appended, not a rewrite


def test_teach_ask_uses_backend_and_grounds_on_context(monkeypatch):
    class _FakeBackend:
        name = "fake:model"

        def generate(self, system, messages, tools=None, max_tokens=2048):
            assert "teaching mode" in system.lower()
            assert "sql injection" in messages[0]["content"].lower()
            return LLMResponse(text="Because the id param was reflected unescaped - classic SQLi setup.")

    monkeypatch.setattr(webapp, "_load_backend", lambda: _FakeBackend())
    j = client.post("/teach/ask", json={
        "question": "why this step?",
        "context": "checking the id param for SQL injection before trying a payload",
    }).json()
    assert "SQLi" in j["answer"] and j["model"] == "fake:model"
    err = client.post("/teach/ask", json={"question": "  "}).json()
    assert "ask a question" in err.get("error", "")


def test_surface_files_mount_serves_the_graph():
    # the StaticFiles mount is bound to WORKSPACE/surface at import time (like the
    # pre-existing /osint-files mount), so this writes into the real workspace dir
    # rather than a monkeypatched one.
    d = webapp.WORKSPACE / "surface"
    d.mkdir(parents=True, exist_ok=True)
    f = d / "test-surface-xyz.html"
    f.write_text("<html>graph</html>", encoding="utf-8")
    try:
        r = client.get("/surface-files/test-surface-xyz.html")
        assert r.status_code == 200
        assert "graph" in r.text
    finally:
        f.unlink(missing_ok=True)


def test_reports_list_reports_sarif_sibling(monkeypatch, tmp_path):
    monkeypatch.setattr(webapp, "WORKSPACE", tmp_path)
    (tmp_path / "report-with-sarif-2026-01-01.md").write_text("# report", encoding="utf-8")
    (tmp_path / "report-with-sarif-2026-01-01.sarif").write_text("{}", encoding="utf-8")
    (tmp_path / "report-no-sarif-2026-01-01.md").write_text("# report", encoding="utf-8")

    rows = {r["name"]: r for r in client.get("/reports").json()}
    assert rows["report-with-sarif-2026-01-01.md"]["sarif_name"] == "report-with-sarif-2026-01-01.sarif"
    assert rows["report-no-sarif-2026-01-01.md"]["sarif_name"] is None


def test_reports_download_sarif_has_sarif_media_type(monkeypatch, tmp_path):
    monkeypatch.setattr(webapp, "WORKSPACE", tmp_path)
    (tmp_path / "report-x-2026-01-01.sarif").write_text('{"version": "2.1.0"}', encoding="utf-8")

    r = client.get("/reports/report-x-2026-01-01.sarif/download")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/sarif+json"
