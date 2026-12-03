"""Traffic log + Repeater tests. No network: record_exchange takes a real
httpx.Response built in-memory, and resend's httpx.request is monkeypatched (same
style as test_tools.py's redirect test). Covers: raw req/resp formatting, per-chat
isolation, the contextvar scoping, the ring-buffer cap, secret redaction in the
log, operator resend (incl. scope enforcement), and the HTTP endpoints."""
import httpx
from fastapi.testclient import TestClient

import c0mr4de.web.app as webapp
import c0mr4de.web.traffic as traffic
from c0mr4de import scope
from c0mr4de.agent.backends import LLMResponse

client = TestClient(webapp.app)


def _resp(method, url, status=200, req_headers=None, body=b"", text="ok", resp_headers=None):
    req = httpx.Request(method, url, headers=req_headers or {}, content=body)
    return httpx.Response(status, request=req, headers=resp_headers or {"Content-Type": "text/html"}, text=text)


def _reset(chat):
    traffic.clear(chat)
    traffic.set_current_chat(None)


# ---- recording ----

def test_records_under_current_chat_and_builds_raw_pairs():
    _reset("cA")
    traffic.set_current_chat("cA")
    try:
        e = traffic.record_exchange(_resp("GET", "http://t.test/items?id=5", text="<html>hi</html>"))
        assert e is not None
        full = traffic.entry("cA", e["id"])
        assert full["method"] == "GET" and full["status"] == 200
        assert "GET /items?id=5 HTTP/1.1" in full["raw_request"]
        assert "HTTP/1.1 200" in full["raw_response"] and "<html>hi</html>" in full["raw_response"]
    finally:
        _reset("cA")


def test_no_chat_means_not_recorded():
    _reset("cNone")
    traffic.set_current_chat(None)
    assert traffic.record_exchange(_resp("GET", "http://t.test/x")) is None


def test_per_chat_isolation_and_newest_first():
    _reset("c1"); _reset("c2")
    traffic.set_current_chat("c1")
    traffic.record_exchange(_resp("GET", "http://t.test/a"))
    traffic.record_exchange(_resp("GET", "http://t.test/b"))
    traffic.set_current_chat("c2")
    traffic.record_exchange(_resp("GET", "http://t.test/c"))
    try:
        h1 = traffic.history("c1")
        assert [e["url"] for e in h1] == ["http://t.test/b", "http://t.test/a"]   # newest first
        assert len(traffic.history("c2")) == 1
    finally:
        _reset("c1"); _reset("c2")


def test_cap_is_enforced():
    _reset("cBig")
    traffic.set_current_chat("cBig")
    try:
        for i in range(traffic._CAP + 25):
            traffic.record_exchange(_resp("GET", f"http://t.test/{i}"))
        assert len(traffic.history("cBig")) == traffic._CAP
    finally:
        _reset("cBig")


def test_secrets_redacted_in_stored_request():
    _reset("cSec")
    traffic.set_current_chat("cSec")
    try:
        e = traffic.record_exchange(_resp("GET", "http://t.test/me",
                                          req_headers={"Cookie": "session=supersecret", "X-Api-Key": "k"}))
        full = traffic.entry("cSec", e["id"])
        assert "supersecret" not in full["raw_request"] and "<redacted in log>" in full["raw_request"]
    finally:
        _reset("cSec")


# ---- resend (Repeater) ----

def test_resend_replays_directly_and_logs(monkeypatch):
    _reset("cR")
    scope.clear_scope()
    sent = {}

    def fake_request(method, url, **kw):
        sent["url"] = url
        return _resp(method, url, status=201, text="replayed-body")

    monkeypatch.setattr(traffic.httpx, "request", fake_request)
    raw = "GET /api/orders?id=9 HTTP/1.1\nHost: shop.test\nCookie: s=abc\n\n"
    out = traffic.resend(raw, base_scheme="https", chat_id="cR")
    try:
        assert out["status"] == 201 and "replayed-body" in out["raw_response"]
        assert sent["url"] == "https://shop.test/api/orders?id=9"
        # the replay is in history, tagged as a replay
        hist = traffic.history("cR")
        assert hist and hist[0]["replay"] is True
    finally:
        _reset("cR")


def test_resend_blocks_out_of_scope(monkeypatch):
    scope.clear_scope()
    scope.set_scope(in_scope=["shop.test"], out_of_scope=["evil.test"])
    called = []
    monkeypatch.setattr(traffic.httpx, "request", lambda *a, **k: called.append(a))
    try:
        out = traffic.resend("GET /x HTTP/1.1\nHost: evil.test\n\n")
        assert "OUT OF SCOPE" in out.get("error", "")
        assert not called                       # never sent
    finally:
        scope.clear_scope()


def test_resend_bad_request_reports_parse_error():
    out = traffic.resend("", base_scheme="https")
    assert "could not parse" in out.get("error", "")


# ---- endpoints ----

def test_endpoints_history_entry_and_clear():
    _reset("cEP")
    traffic.set_current_chat("cEP")
    traffic.record_exchange(_resp("GET", "http://t.test/z"))
    traffic.set_current_chat(None)
    try:
        hist = client.get("/traffic/cEP").json()["entries"]
        assert len(hist) == 1
        eid = hist[0]["id"]
        full = client.get(f"/traffic/cEP/entry/{eid}").json()
        assert "raw_request" in full and "raw_response" in full
        missing = client.get("/traffic/cEP/entry/999999").json()
        assert missing.get("error") == "not found"
        assert client.post("/traffic/cEP/clear").json()["cleared"] == 1
        assert client.get("/traffic/cEP").json()["entries"] == []
    finally:
        _reset("cEP")


def test_assist_endpoint_uses_backend(monkeypatch):
    class _FakeBackend:
        name = "fake:model"

        def generate(self, system, messages, tools=None, max_tokens=2048):
            assert "operator" in system.lower()
            return LLMResponse(text="Try a time-based payload: ' OR SLEEP(5)-- -")

    monkeypatch.setattr(webapp, "_load_backend", lambda: _FakeBackend())
    j = client.post("/traffic/assist", json={"question": "how do I test this id param?",
                                             "request_text": "GET /x?id=1", "response_text": "200 ok"}).json()
    assert "SLEEP" in j["answer"] and j["model"] == "fake:model"
    err = client.post("/traffic/assist", json={"question": "  "}).json()
    assert "ask a question" in err.get("error", "")
