"""Drive mode: an outside brain runs c0mr4de's tools inside the engine. It must go
through the same scope + approval gate as Plugin Mode, never around it."""
from fastapi.testclient import TestClient

from c0mr4de import scope
from c0mr4de.mcp import gate
from c0mr4de.web.app import app

client = TestClient(app)


def test_tool_refused_without_a_driven_session():
    client.post("/drive/end", json={})
    r = client.post("/drive/tool", json={"name": "payloads", "args": {"category": "xss"}}).json()
    assert r["ok"] is False and "drive/start" in r["result"]


def test_drive_runs_a_passive_tool_and_saves_the_session():
    r = client.post("/drive/start", json={"task": "unit test"}).json()
    assert r["chat_id"]
    out = client.post("/drive/tool", json={"name": "payloads", "args": {"category": "xss", "limit": 2}}).json()
    assert out["ok"] is True and out["result"]
    assert client.get("/drive/status").json()["calls"] == 1
    end = client.post("/drive/end", json={"summary": "done"}).json()
    assert end["ok"] is True and end["chat_id"] == r["chat_id"]


def test_scope_still_blocks_out_of_scope_hosts_even_when_armed():
    scope.set_scope(in_scope=["inscope.test"], out_of_scope=["evil.test"])
    gate.arm(1)
    try:
        client.post("/drive/start", json={"task": "scope test"})
        out = client.post("/drive/tool", json={"name": "http_request",
                                               "args": {"url": "http://evil.test/", "method": "GET"}}).json()
        assert out["ok"] is False
        assert "scope" in out["result"].lower()
    finally:
        gate.disarm()
        scope.clear_scope()
        client.post("/drive/end", json={})


def test_unknown_tool_is_rejected():
    client.post("/drive/start", json={"task": "t"})
    try:
        r = client.post("/drive/tool", json={"name": "no_such_tool", "args": {}}).json()
        assert r["ok"] is False and "unknown tool" in r["result"]
    finally:
        client.post("/drive/end", json={})
