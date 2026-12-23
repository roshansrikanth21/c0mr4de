"""verify_finding sends injection payloads, race bursts and CSRF replays, so it needs operator
approval and passes the fail-closed scope check like any other active tool."""
import http.server
import threading

import httpx
import pytest

from c0mr4de import scope, verifier
from c0mr4de.mcp import gate
from c0mr4de.tools import oob, web
from c0mr4de.tools.verify import verify_finding

TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoidXNlciJ9.c2ln"
LISTED = "GET /go?next=/&id=1 HTTP/1.1\nHost: shop.test\n\n"
UNLISTED = f"GET /go?next=/&id=1 HTTP/1.1\nHost: evil.test\nAuthorization: Bearer {TOKEN}\n\n"
UNLISTED_FORM = "POST /email HTTP/1.1\nHost: evil.test\nCookie: s=1\n\nemail=a@b.test"


@pytest.fixture(autouse=True)
def rules(tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "_DIR", tmp_path)
    monkeypatch.setattr(gate, "_ARMED", tmp_path / "_armed.json")
    monkeypatch.setattr(gate, "_LOG", tmp_path / "_audit.log")
    scope.clear_scope()
    scope.set_scope(in_scope=["shop.test"])
    yield
    scope.clear_scope()


@pytest.fixture
def sent(monkeypatch):
    """Record every request the verifier tries to send, without sending it."""
    urls = []

    def spy(method, url, **kw):
        urls.append(url)
        return httpx.Response(200, text="a record of some sort", request=httpx.Request(method, url))
    monkeypatch.setattr(httpx, "request", spy)
    monkeypatch.setattr(oob, "oob_start", lambda: "")
    monkeypatch.setitem(oob._state, "domain", "x.callback.test")
    return urls


def test_verify_finding_needs_the_operator():
    assert scope.is_active_tool("verify_finding")
    ok, why = gate.guard("verify_finding", {"claim": "crlf", "url": "http://shop.test/", "point": "path"}, None)
    assert not ok and "approval" in why
    [pending] = gate.list_pending()
    assert pending["target"] == "http://shop.test/" and pending["action_class"] == "exploit_attempt"


def test_the_approval_receipt_shows_the_host_inside_a_raw_request():
    gate.guard("verify_finding", {"claim": "sqli", "request": LISTED, "point": "id"}, None)
    [pending] = gate.list_pending()
    assert pending["target"] == "https://shop.test/go?next=/&id=1"


@pytest.mark.parametrize("key", ["url", "request", "control_request", "state_request"])
def test_an_unlisted_host_is_refused_before_approval_even_when_armed(key):
    value = "http://evil.test/" if key == "url" else UNLISTED
    args = {"claim": "idor", "url": "http://shop.test/", key: value}
    assert "fail-closed" in scope.block_tool_args("verify_finding", args)   # agent loop and hivemind
    gate.arm(5)
    ok, why = gate.guard("verify_finding", args, None)                      # MCP and driven sessions
    assert not ok and "fail-closed" in why and not gate.list_pending()


@pytest.mark.parametrize("claim", verifier.CLAIMS)
def test_no_claim_sends_anything_to_an_unlisted_host(claim, sent):
    """The sender refuses on its own, and a refusal must not read as 'not vulnerable'."""
    raw = UNLISTED_FORM if claim == "csrf" else UNLISTED
    out = verify_finding(claim=claim, request=raw, control_request=raw, point="" if claim == "csrf" else "next",
                         field="role", value="admin")
    assert not sent, out
    assert out.startswith("[ERROR]") and "declared scope" in out, out


def test_a_csrf_state_read_is_scope_checked_too(sent):
    form = "POST /email HTTP/1.1\nHost: shop.test\nCookie: s=1\n\nemail=a@b.test"
    out = verify_finding(claim="csrf", request=form, state_request=UNLISTED, state_marker="a@b.test")
    assert not sent and "declared scope" in out, out


def test_an_idor_control_request_is_scope_checked_too(sent):
    out = verify_finding(claim="idor", request=LISTED, control_request=UNLISTED)
    assert not any("evil.test" in u for u in sent) and "declared scope" in out, out


def test_a_redirect_to_an_unlisted_host_is_shown_but_not_followed():
    hits = []

    class App(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(302)
            self.send_header("Location", f"http://localhost:{self.server.server_port}/elsewhere")
            self.end_headers()

        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    scope.set_scope(in_scope=["127.0.0.1"])
    try:
        resp = web._request(f"http://127.0.0.1:{server.server_port}/")
    finally:
        server.shutdown()
        server.server_close()
    assert resp.status_code == 302 and "elsewhere" in resp.headers["location"] and hits == ["/"]
