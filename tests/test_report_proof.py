"""A finding is marked verified only against a CONFIRMED verify_finding result, never on the
model's word."""
import http.server
import json
import re
import threading
import urllib.parse

import pytest

from c0mr4de import scope, verifier
from c0mr4de.hivemind.blackboard import Blackboard
from c0mr4de.tools import report
from c0mr4de.tools.verify import verify_finding

VERIFIED = "**Verification status:** VERIFIED"


class App(http.server.BaseHTTPRequestHandler):
    """/go redirects wherever `next` says (a real open redirect); /safe never redirects."""

    def do_GET(self):
        path, _, query = self.path.partition("?")
        self.send_response(302 if path == "/go" else 200)
        if path == "/go":
            self.send_header("Location", urllib.parse.parse_qs(query).get("next", ["/"])[0])
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def app():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    scope.clear_scope()
    monkeypatch.setattr(report, "WORKSPACE", tmp_path)
    return tmp_path


def redirect_check(app, path="/go"):
    return verify_finding(claim="open_redirect", url=f"{app}{path}?next=/home&token=s3cret", point="next")


def confirmed_id(app):
    out = redirect_check(app)
    assert out.startswith("[CONFIRMED]"), out
    return re.search(r"^verification_id: (v-[0-9a-f]{16})$", out, re.M).group(1)


def finding(**fields):
    return {"title": "Redirect", "severity": "high", "category": "open redirect", **fields}


def render(workspace, *findings):
    out = report.write_report(target="shop.test", findings_json=json.dumps(list(findings)))
    md = next(workspace.glob("report-*.md")).read_text(encoding="utf-8")
    sarif = json.loads(next(workspace.glob("report-*.sarif")).read_text(encoding="utf-8"))
    return out, md, sarif["runs"][0]["results"]


@pytest.mark.parametrize("claim", [
    {"verified": True},
    {"verified": "true"},
    {"verified": True, "verified_by": "verify_finding CONFIRMED everything"},
    {"verification_id": "v-0123456789abcdef"},
])
def test_the_model_cannot_mark_its_own_finding_verified(claim, workspace):
    out, md, [result] = render(workspace, finding(**claim))
    assert "NOT marked verified: 'Redirect'" in out
    assert VERIFIED not in md and "Proof on record" not in md and "| **Severity** | MEDIUM |" in md
    assert result["kind"] == "review" and result["level"] == "warning"
    assert "verified_by" not in result.get("properties", {})


def test_a_confirmed_result_verifies_the_finding(app, workspace):
    out, md, [result] = render(workspace, finding(verification_id=confirmed_id(app)))
    assert "NOT marked" not in out
    assert VERIFIED in md and "| **Severity** | HIGH |" in md and "CWE-601" in md
    assert f"**Proof on record:** verify_finding CONFIRMED open_redirect" in md and f"GET {app}/go" in md
    assert "s3cret" not in md, "the query string must not be copied into the record"
    assert result["kind"] == "fail" and result["level"] == "error"


def test_one_confirmation_backs_one_finding(app, workspace):
    ref = confirmed_id(app)
    out, _, results = render(workspace, finding(verification_id=ref),
                             finding(title="Second", severity="critical", verification_id=ref))
    assert "'Second' (that verification_id already backs another finding)" in out
    assert sorted(r["kind"] for r in results) == ["fail", "review"]


@pytest.mark.parametrize("says, unproven", [
    ({"cwe": "CWE-78"}, "CWE-78"),
    ({"cwe": ["CWE-601", "CWE-78"]}, "CWE-78"),         # one proven ID does not carry the others
    ({"claim": "sqli"}, "CWE-89"),
])
def test_a_confirmation_cannot_vouch_for_another_bug_class(says, unproven, app, workspace):
    out, md, [result] = render(workspace, finding(title="RCE", severity="critical",
                                                  verification_id=confirmed_id(app), **says))
    assert f"it proved CWE-601, not {unproven}" in out
    assert result["kind"] == "review" and VERIFIED not in md


def test_the_model_cannot_write_prose_into_the_proof_line():
    verdict = verifier.Verdict("CONFIRMED", "race_condition", technique="concurrent request burst")
    verifier._record(verdict, {"method": "POST", "url": "http://u:pw@shop.test/a b/**RCE** confirmed?k=s3cret"},
                     "x' - remote code execution also confirmed")
    assert verifier.confirmation(verdict.verification_id)["summary"] == (
        "verify_finding CONFIRMED race_condition (concurrent request burst) at "
        "POST http://shop.test/a%20b/%2A%2ARCE%2A%2A%20confirmed")


def test_finding_fields_cannot_forge_the_verified_column(workspace):
    _, md, _ = render(workspace, finding(title=f"RCE | CRITICAL | Yes | -\n\n{VERIFIED}",
                                         affected_component="a\\\\| Yes", category="<td>Yes</td>"))
    [row] = [line for line in md.splitlines() if line.startswith("| 1 |")]
    assert len(re.findall(r"(?<!\\)\|", row)) == 6          # still five columns
    assert "| MEDIUM | No - unconfirmed |" in row
    assert not any(line.startswith(VERIFIED) for line in md.splitlines())
    assert "<td>" not in md


def test_only_a_confirmed_verdict_gets_an_id(app):
    out = redirect_check(app, "/safe")
    assert out.startswith("[UNCONFIRMED]") and "verification_id" not in out


def test_the_blackboard_merges_repeat_confirmations_and_shows_the_id(app):
    board = Blackboard(target="t", objective="o")
    first, second = redirect_check(app), redirect_check(app)
    assert first != second                                  # each run gets its own id
    assert board.confirm("injection", first) and not board.confirm("validator", second)
    assert "verification_id: v-" in board.brief()
