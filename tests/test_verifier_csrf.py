"""CSRF (CWE-352) verifier tests. HTTP is faked: forged / legit sends go through
httpx.request (patched), state read-backs through c0mr4de.tools.web._request
(patched). No network. The fake server below changes its "account state" only
when its policy accepts a request, so CONFIRMED can only come from a real
state change read back - exactly what the verifier must require."""
import json
import urllib.parse

import httpx
import pytest

import c0mr4de.verifier as v
from c0mr4de import auth, scope

HOST = "https://t.example"
MARKER = "c0mr4de-csrf@example.net"
TOKEN = "REALTOKEN1234567890abcdef"
REQ_BODY = f"csrfmiddlewaretoken={TOKEN}&email={urllib.parse.quote(MARKER)}"


class FakeResp:
    def __init__(self, status=200, text="", headers=None):
        self.status_code = status
        self.text = text
        self.headers = {"content-type": "text/html", **(headers or {})}

    @property
    def is_redirect(self):
        return self.status_code in (301, 302, 303, 307, 308)


class Server:
    """policy(send) -> True (accept: apply the change), False (403 CSRF error),
    or a FakeResp to return verbatim with no state change."""

    def __init__(self, policy, state="email: old@example.net"):
        self.policy, self.state = policy, state
        self.sends, self.reads = [], 0

    def http(self, method, url, headers=None, content=None, timeout=None, follow_redirects=None):
        assert follow_redirects is False          # every csrf send is single-hop
        body = content.decode() if isinstance(content, bytes) else (content or "")
        s = {"method": method, "url": url, "headers": dict(headers or {}), "body": body}
        self.sends.append(s)
        out = self.policy(s)
        if isinstance(out, FakeResp):
            return out
        if out:
            if MARKER in urllib.parse.unquote_plus(body):
                self.state = f"email: {MARKER}"
            return FakeResp(text="Saved.")
        return FakeResp(403, "CSRF verification failed. Request aborted.")

    def read(self, url, method="GET", hdrs=None, body=""):
        self.reads += 1
        return FakeResp(text=f"<h1>Account</h1><p>{self.state}</p>")


@pytest.fixture(autouse=True)
def _clean():
    auth.clear_auth()
    scope.clear_scope()
    yield
    auth.clear_auth()
    scope.clear_scope()


def install(monkeypatch, srv):
    monkeypatch.setattr(httpx, "request", srv.http)
    monkeypatch.setattr("c0mr4de.tools.web._request", srv.read)


def post_req(**extra_headers):
    return {"method": "POST", "url": f"{HOST}/account/email",
            "headers": {"Host": "t.example", "Cookie": "session=abc",
                        "Content-Type": "application/x-www-form-urlencoded", **extra_headers},
            "body": REQ_BODY}


STATE = {"method": "GET", "url": f"{HOST}/account", "headers": {"Cookie": "session=abc"}, "body": ""}


def h(send, name):
    return next((val for k, val in send["headers"].items() if k.lower() == name.lower()), None)


def valid_token(s):
    return f"csrfmiddlewaretoken={TOKEN}" in s["body"]


def csrf(req, **kw):
    return v.verify("csrf", req, **kw)


# ---------- verdicts ----------

def test_unprotected_endpoint_confirmed_by_state_readback(monkeypatch):
    srv = Server(lambda s: True)
    install(monkeypatch, srv)
    r = csrf(post_req(), state_request=STATE, state_marker=MARKER)
    assert r.verdict == "CONFIRMED"
    assert r.technique == "cross-site replay, token stripped"
    assert "<form" in r.reproduction and "curl" in r.reproduction
    assert "SameSite" in r.detail
    assert len(srv.sends) == 1                       # stopped at the first confirmation
    assert "csrfmiddlewaretoken" not in srv.sends[0]["body"]


def test_token_enforced_is_unconfirmed_defended(monkeypatch):
    srv = Server(valid_token)
    install(monkeypatch, srv)
    r = csrf(post_req(), state_request=STATE, state_marker=MARKER)
    assert r.verdict == "UNCONFIRMED" and "Defended" in r.detail
    assert len(srv.sends) == 4                       # V1, V2, V3, then legit once, last
    assert valid_token(srv.sends[-1]) and not any(valid_token(s) for s in srv.sends[:3])


def test_null_origin_bypass_confirmed_via_v3(monkeypatch):
    srv = Server(lambda s: h(s, "Origin") == "null")
    install(monkeypatch, srv)
    r = csrf(post_req(), state_request=STATE, state_marker=MARKER)
    assert r.verdict == "CONFIRMED" and "Origin: null" in r.technique
    assert "sandbox=" in r.reproduction and "no-referrer" in r.reproduction
    assert h(srv.sends[-1], "Referer") is None


def test_presence_only_token_check_confirmed_via_forged_token(monkeypatch):
    srv = Server(lambda s: "csrfmiddlewaretoken=" in s["body"])
    install(monkeypatch, srv)
    r = csrf(post_req(), state_request=STATE, state_marker=MARKER)
    assert r.verdict == "CONFIRMED" and r.technique == "cross-site replay, forged token"
    forged = urllib.parse.parse_qs(srv.sends[-1]["body"])["csrfmiddlewaretoken"][0]
    assert forged == "0" * len(TOKEN)


def test_forged_200_without_state_change_is_not_confirmed(monkeypatch):
    # forged requests get a cheerful 200 but change nothing; only the real one does
    srv = Server(lambda s: True if valid_token(s) else FakeResp(200, f"Saved {MARKER}"))
    install(monkeypatch, srv)
    r = csrf(post_req(), state_request=STATE, state_marker=MARKER)
    assert r.verdict == "UNCONFIRMED" and "state did not change" in r.detail


def test_no_state_pair_is_only_a_lead_even_when_marker_echoed(monkeypatch):
    srv = Server(lambda s: FakeResp(200, f"<input name=email value='{MARKER}'>"))
    install(monkeypatch, srv)
    r = csrf(post_req())
    assert r.verdict == "INCONCLUSIVE" and "state_request" in r.detail
    assert len(srv.sends) == 1 and srv.reads == 0     # one forged send, nothing more


def test_marker_already_present_sends_nothing_forged(monkeypatch):
    srv = Server(lambda s: True, state=f"email: {MARKER}")
    install(monkeypatch, srv)
    r = csrf(post_req(), state_request=STATE, state_marker=MARKER)
    assert r.verdict == "INCONCLUSIVE" and "not discriminating" in r.detail
    assert srv.sends == []


def test_bearer_only_request_is_unconfirmed_with_zero_sends(monkeypatch):
    srv = Server(lambda s: True)
    install(monkeypatch, srv)
    req = post_req()
    del req["headers"]["Cookie"]
    req["headers"]["Authorization"] = "Bearer abc"
    r = csrf(req, state_request=STATE, state_marker=MARKER)
    assert r.verdict == "UNCONFIRMED" and "bearer" in r.detail.lower()
    assert srv.sends == [] and srv.reads == 0


def test_put_is_unconfirmed_with_zero_sends(monkeypatch):
    srv = Server(lambda s: True)
    install(monkeypatch, srv)
    req = {**post_req(), "method": "PUT"}
    r = csrf(req, state_request=STATE, state_marker=MARKER)
    assert r.verdict == "UNCONFIRMED" and "preflight" in r.detail
    assert srv.sends == [] and srv.reads == 0


def test_forged_request_is_browser_faithful(monkeypatch):
    srv = Server(lambda s: False)
    install(monkeypatch, srv)
    req = {"method": "POST", "url": f"{HOST}/api/email",
           "headers": {"Host": "t.example", "Cookie": "session=abc", "Authorization": "Bearer op",
                       "X-CSRF-Token": TOKEN, "X-Requested-With": "XMLHttpRequest",
                       "Content-Type": "application/json", "Origin": HOST, "Referer": HOST + "/settings",
                       "Sec-Fetch-Site": "same-origin", "Accept": "application/json"},
           "body": json.dumps({"email": MARKER})}
    csrf(req, state_request=STATE, state_marker=MARKER)
    forged = srv.sends[:-1]
    assert len(forged) == 2                          # header token: V2 skipped (a form cannot set headers)
    for s in forged:
        names = {k.lower() for k in s["headers"]}
        assert not names & {"authorization", "x-csrf-token", "x-requested-with"}
        assert h(s, "Cookie") == "session=abc" and h(s, "Accept") == "application/json"
        assert h(s, "Content-Type") == "text/plain"   # JSON-CSRF shape
        assert h(s, "Sec-Fetch-Site") == "cross-site"
        assert json.loads(s["body"]) == {"email": MARKER}
    assert h(forged[0], "Origin") == "https://c0mr4de-csrf.example.net"
    assert h(forged[0], "Referer").startswith("https://c0mr4de-csrf.example.net/")
    assert h(forged[1], "Origin") == "null"
    legit = srv.sends[-1]
    assert h(legit, "X-CSRF-Token") == TOKEN and h(legit, "Authorization") == "Bearer op"


def test_redirect_to_login_reads_as_rejected(monkeypatch):
    srv = Server(lambda s: True if valid_token(s) else FakeResp(302, "", {"location": "/login?next=/account"}))
    install(monkeypatch, srv)
    r = csrf(post_req())
    assert r.verdict == "UNCONFIRMED"
    assert all("rejected" in e for e in r.evidence if e.startswith("cross-site replay"))


def test_stored_auth_forged_send_carries_cookie_only(monkeypatch):
    auth.set_auth("t.example", cookie="session=stored", headers={"Authorization": "Bearer op"})
    srv = Server(valid_token)
    install(monkeypatch, srv)
    req = post_req()
    del req["headers"]["Cookie"]
    r = csrf(req)
    assert r.verdict == "UNCONFIRMED"
    for s in srv.sends[:-1]:
        assert h(s, "Cookie") == "session=stored" and h(s, "Authorization") is None
    assert h(srv.sends[-1], "Authorization") == "Bearer op"   # the operator's own legit request


def test_out_of_scope_is_error(monkeypatch):
    srv = Server(lambda s: True)
    install(monkeypatch, srv)
    scope.set_scope(out_of_scope=["t.example"])
    r = csrf(post_req())
    assert r.verdict == "ERROR" and "scope" in r.detail.lower()
    assert srv.sends == []


def test_legit_rejected_too_is_inconclusive_stale_session(monkeypatch):
    srv = Server(lambda s: False)
    install(monkeypatch, srv)
    r = csrf(post_req())
    assert r.verdict == "INCONCLUSIVE" and "stale" in r.detail


def test_legit_does_not_change_state_is_inconclusive(monkeypatch):
    srv = Server(lambda s: FakeResp(403, "Forbidden"))
    install(monkeypatch, srv)
    r = csrf(post_req(), state_request=STATE, state_marker=MARKER)
    assert r.verdict == "INCONCLUSIVE"


def test_get_without_token_confirmed_with_navigation_poc(monkeypatch):
    srv = Server(lambda s: True)
    install(monkeypatch, srv)

    def http(method, url, headers=None, content=None, timeout=None, follow_redirects=None):
        if "email=" in url:
            srv.state = f"email: {MARKER}"
        srv.sends.append({"method": method, "url": url, "headers": headers, "body": ""})
        return FakeResp(text="ok")
    monkeypatch.setattr(httpx, "request", http)
    req = {"method": "GET", "url": f"{HOST}/set?email={urllib.parse.quote(MARKER)}&a=<b>",
           "headers": {"Cookie": "session=abc"}, "body": ""}
    r = csrf(req, state_request=STATE, state_marker=MARKER)
    assert r.verdict == "CONFIRMED" and r.technique == "cross-site replay, no token"
    assert 'method="GET"' in r.reproduction and "&lt;b&gt;" in r.reproduction   # HTML-escaped


def test_point_names_a_custom_token(monkeypatch):
    srv = Server(lambda s: "tk=" + TOKEN in s["body"])
    install(monkeypatch, srv)
    req = {**post_req(), "body": f"tk={TOKEN}&email={MARKER}"}
    r = csrf(req, point="body:tk", value="attacker", state_request=STATE, state_marker=MARKER)
    assert r.verdict == "UNCONFIRMED"
    assert any("tk=attacker" in s["body"] for s in srv.sends)


# ---------- integration ----------

def test_tool_parses_raw_state_request_end_to_end(monkeypatch):
    from c0mr4de.tools.verify import verify_finding
    assert "csrf" in v.CLAIMS
    srv = Server(lambda s: True)
    install(monkeypatch, srv)
    raw = ("POST /account/email HTTP/1.1\nHost: t.example\nCookie: session=abc\n"
           "Content-Type: application/x-www-form-urlencoded\n\n" + REQ_BODY)
    out = verify_finding(claim="csrf", request=raw, state_request="GET /account HTTP/1.1\nHost: t.example\n\n",
                         state_marker=MARKER)
    assert out.startswith("[CONFIRMED] claim: csrf") and srv.reads == 2
    hint = verify_finding(claim="csrf")
    assert "state_request" in hint and "state_marker" in hint


def test_client_side_specialist_routes_csrf():
    from c0mr4de.hivemind.agents import CLIENT_SIDE, VALIDATOR
    assert "csrf.md" in CLIENT_SIDE.playbooks and CLIENT_SIDE.playbooks[0] == "xss.md"
    assert "claim=csrf" in CLIENT_SIDE.system and "CSRF" in CLIENT_SIDE.domain
    primer = CLIENT_SIDE.domain_primer()
    assert "Cross-Site Scripting" in primer and "Cross-Site Request Forgery" in primer
    assert "[...]" not in primer                      # nothing truncated
    assert "claim=csrf" in VALIDATOR.system


def test_cwe_352_is_tagged_everywhere():
    from c0mr4de import cwe
    assert cwe.validate() == []
    assert cwe.cwes_for_claim("csrf") == ("CWE-352",)
    assert "csrf.md" in cwe.playbooks_for(352)
    assert {"client-side", "validator"} <= set(cwe.specialists_for(352))
