"""CWE carried on findings, hop by hop: cwe.py helpers -> verifier.Verdict ->
hivemind Blackboard -> aggregate.merge -> reportgen markdown -> write_report.
All offline: no network, no model. SARIF hops live in test_sarifgen.py."""
import json

import pytest

from c0mr4de import cwe
from c0mr4de.hivemind.aggregate import finding_key, merge
from c0mr4de.hivemind.blackboard import Blackboard, cwes_from_text
from c0mr4de.reportgen import generate_report
from c0mr4de.verifier import CLAIMS, Verdict


# --- cwe.py helpers ---------------------------------------------------------

@pytest.mark.parametrize("value, want", [
    ("CWE-89", ["CWE-89"]),
    ("cwe-89", ["CWE-89"]),
    ("CWE 89", ["CWE-89"]),
    (89, ["CWE-89"]),
    ("89", ["CWE-89"]),
    (["CWE-367", 362], ["CWE-362", "CWE-367"]),
    ("CWE-79, CWE-89", ["CWE-79", "CWE-89"]),
    ("CWE-89 (SQL Injection, Top 25 #2)", ["CWE-89"]),   # stray numbers ignored once "CWE" is named
    (["CWE-89", "cwe-89", 89], ["CWE-89"]),               # de-duplicated
    ("CWE-99999", ["CWE-99999"]),                         # unindexed but well-formed: kept (Q25)
    (None, []), ("", []), ("sql injection", []), (True, []), (0, []), (-5, []), ({"a": 1}, []),
])
def test_coerce_is_lenient(value, want):
    assert cwe.coerce(value) == want


def test_for_verdict_auto_narrows_to_technique():
    assert cwe.for_verdict("auto", "sqli") == ["CWE-89"]
    assert cwe.for_verdict("auto", "xss") == ["CWE-79"]
    assert cwe.for_verdict("auto") == ["CWE-89", "CWE-79"]   # index order, both classes
    assert cwe.for_verdict("race_condition") == ["CWE-362", "CWE-367"]
    assert cwe.for_verdict("nope") == []
    assert cwe.for_verdict("") == []


def test_for_verdict_never_raises_on_broken_index():
    class Broken:
        @property
        def claims(self):
            raise RuntimeError("boom")
    assert cwe.for_verdict("sqli", index=Broken()) == []


def test_for_finding_explicit_then_claim_never_category():
    assert cwe.for_finding({"cwe": "89"}) == ["CWE-89"]
    assert cwe.for_finding({"claim": "jwt"}) == ["CWE-347"]
    assert cwe.for_finding({"cwe": "CWE-601", "claim": "jwt"}) == ["CWE-601"]
    assert cwe.for_finding({"category": "SQL Injection", "title": "SQLi in id"}) == []
    assert cwe.for_finding("not a dict") == []


def test_url_tag_and_name():
    assert cwe.url("CWE-89") == "https://cwe.mitre.org/data/definitions/89.html"
    assert cwe.sarif_tag("CWE-89") == "external/cwe/cwe-089"
    assert cwe.sarif_tag("CWE-1336") == "external/cwe/cwe-1336"
    assert cwe.name_of("CWE-89").startswith("Improper Neutralization")
    assert cwe.name_of("CWE-99999") == ""


# --- hop 1: Verdict ---------------------------------------------------------

@pytest.mark.parametrize("claim", [c for c in CLAIMS if c != "auto"])
def test_every_claim_verdict_carries_its_index_cwes(claim):
    v = Verdict("CONFIRMED", claim)
    assert v.cwe == cwe.coerce(cwe.cwes_for_claim(claim))
    assert v.cwe   # every claim maps to at least one CWE


def test_verdict_cwe_on_every_status_not_only_confirmed():
    for status in ("CONFIRMED", "UNCONFIRMED", "INCONCLUSIVE", "ERROR"):
        assert Verdict(status, "idor").cwe == ["CWE-639"]


def test_verdict_auto_uses_technique_class():
    assert Verdict("CONFIRMED", "auto", technique="sqli").cwe == ["CWE-89"]
    assert Verdict("CONFIRMED", "auto", technique="xss").cwe == ["CWE-79"]


def test_verdict_unknown_claim_is_empty_not_an_error():
    v = Verdict("ERROR", "made_up", detail="unknown claim")
    assert v.cwe == []
    assert "cwe:" not in v.to_text()


def test_verdict_explicit_cwe_is_normalized_and_kept():
    assert Verdict("CONFIRMED", "sqli", cwe=["cwe-943"]).cwe == ["CWE-943"]
    assert Verdict("CONFIRMED", "sqli", cwe="89").cwe == ["CWE-89"]


def test_verdict_positional_construction_unchanged():
    v = Verdict("CONFIRMED", "jwt", "alg none", ["e1"], "curl ...", "detail")
    assert (v.technique, v.evidence, v.reproduction, v.detail) == ("alg none", ["e1"], "curl ...", "detail")
    assert v.cwe == ["CWE-347"]


def test_verdict_to_dict_and_to_text():
    v = Verdict("CONFIRMED", "race_condition", technique="burst", detail="d")
    assert v.to_dict()["cwe"] == ["CWE-362", "CWE-367"]
    lines = v.to_text().splitlines()
    assert lines[0] == "[CONFIRMED] claim: race_condition  technique: burst"   # header untouched
    assert lines[1] == "cwe: CWE-362, CWE-367"


def test_verdict_cwe_line_does_not_change_finding_key():
    with_cwe = Verdict("CONFIRMED", "jwt", technique="alg none", detail="at https://x.test/api/me").to_text()
    without = with_cwe.replace("cwe: CWE-347\n", "")
    assert "cwe: CWE-347" in with_cwe
    assert finding_key(with_cwe) == finding_key(without)


def test_verifier_dispatch_error_verdict_still_has_cwe():
    from c0mr4de.verifier import verify
    req = {"method": "GET", "url": "http://example.test/x", "headers": {}, "body": ""}
    v = verify("sqli", req)   # no injection point -> ERROR before any network I/O
    assert v.verdict == "ERROR"
    assert v.cwe == ["CWE-89"]


# --- hop 2: Blackboard ------------------------------------------------------

def test_cwes_from_text_order():
    assert cwes_from_text("[CONFIRMED] claim: sqli\ncwe: CWE-943") == ["CWE-943"]       # cwe: line wins
    assert cwes_from_text("[CONFIRMED] claim: idor  technique: x") == ["CWE-639"]       # claim header
    assert cwes_from_text("[CONFIRMED] claim: auto  technique: xss") == ["CWE-79"]
    assert cwes_from_text("XSS CONFIRMED in a real browser at ?q=") == ["CWE-79"]      # _confirmed_class
    assert cwes_from_text("SQLi confirmed (time-based) on id") == ["CWE-89"]
    assert cwes_from_text("found something interesting") == []
    assert cwes_from_text("") == [] and cwes_from_text(None) == []


def test_confirm_derives_cwe_from_verdict_text():
    bb = Blackboard("t", "o")
    assert bb.confirm("validator", Verdict("CONFIRMED", "jwt", technique="sig").to_text())
    assert bb.confirmed[0]["cwe"] == ["CWE-347"]
    assert bb.confirmed[0]["agent"] == "validator"


def test_confirm_explicit_cwe_wins_and_unknown_is_empty_list():
    bb = Blackboard("t", "o")
    bb.confirm("a", "claim: sqli at /a", cwe=89)
    bb.confirm("b", "something confirmed but unclassified")
    assert bb.confirmed[0]["cwe"] == ["CWE-89"]
    assert bb.confirmed[1]["cwe"] == []        # key always present on confirmed entries


def test_confirm_derives_before_text_cap():
    bb = Blackboard("t", "o")
    text = "x" * 1500 + "\nclaim: ssrf"
    bb.confirm("a", text)
    assert bb.confirmed[0]["cwe"] == ["CWE-918"]
    assert len(bb.confirmed[0]["text"]) == 1200


def test_other_buckets_and_dedup_unchanged():
    bb = Blackboard("t", "o")
    bb.lead("a", "claim: sqli lead")
    assert bb.leads == [{"agent": "a", "text": "claim: sqli lead"}]
    assert bb.confirm("a", "claim: xss at /p")
    assert not bb.confirm("b", "claim: xss at /p")   # dedup still applies
    assert len(bb.confirmed) == 1


def test_brief_shows_cwe_even_when_text_is_sliced():
    bb = Blackboard("t", "o")
    bb.confirm("a", "claim: idor " + "y" * 400)
    line = [l for l in bb.brief().splitlines() if l.startswith("  - [a]")][0]
    assert line.endswith("[CWE-639]")


# --- hop 3: aggregate.merge -------------------------------------------------

def _board(*texts, cwe_override=None):
    bb = Blackboard("t", "o")
    for t in texts:
        bb.confirm("v", t, cwe=cwe_override)
    return bb


def test_merge_carries_cwe():
    t = Verdict("CONFIRMED", "jwt", technique="alg none", detail="https://x.test/me").to_text()
    out = merge([_board(t), _board(t)])
    assert len(out.confirmed) == 1
    assert out.confirmed[0]["cwe"] == ["CWE-347"]
    assert out.confirmed[0]["reproducibility"] == "2/2"


def test_merge_unions_cwe_across_runs():
    t = "[CONFIRMED] claim: race_condition  technique: burst\nhttps://x.test/redeem"
    a = _board(t, cwe_override="CWE-362")
    b = _board(t, cwe_override="CWE-367")
    out = merge([a, b])
    assert out.confirmed[0]["cwe"] == ["CWE-362", "CWE-367"]


def test_merge_falls_back_to_text_for_legacy_entries():
    bb = Blackboard("t", "o")
    bb.confirmed.append({"agent": "old", "text": "[CONFIRMED] claim: open_redirect  technique: 3xx"})
    out = merge([bb])
    assert out.confirmed[0]["cwe"] == ["CWE-601"]


# --- hop 4: reportgen markdown ----------------------------------------------

def _f(**kw):
    base = {"title": "SQLi in id", "severity": "high", "category": "SQL Injection",
            "description": "d", "verified": True}
    base.update(kw)
    return base


def test_report_detail_table_has_linked_cwe_row():
    md = generate_report("t", [_f(cwe="CWE-89")])
    row = [l for l in md.splitlines() if l.startswith("| **CWE** |")]
    assert len(row) == 1
    assert "[CWE-89](https://cwe.mitre.org/data/definitions/89.html)" in row[0]
    assert "SQL Command" in row[0]


def test_report_cwe_from_claim_and_lenient_shapes():
    md = generate_report("t", [_f(title="A", claim="race_condition"), _f(title="B", cwe="601, 79")])
    rows = [l for l in md.splitlines() if l.startswith("| **CWE** |")]
    assert any("CWE-362" in r and "CWE-367" in r for r in rows)
    assert any("CWE-79" in r and "CWE-601" in r for r in rows)


def test_report_unknown_cwe_kept_with_blank_name_and_no_row_without_cwe():
    md = generate_report("t", [_f(title="A", cwe="CWE-99999"), _f(title="B")])
    rows = [l for l in md.splitlines() if l.startswith("| **CWE** |")]
    assert rows == ["| **CWE** | [CWE-99999](https://cwe.mitre.org/data/definitions/99999.html) |"]


def test_report_summary_table_unchanged_and_input_not_mutated():
    findings = [_f(cwe=89)]
    md = generate_report("t", findings)
    assert "| # | Title | Severity | Verified | Component |" in md
    assert findings[0]["cwe"] == 89


# --- hop 4b: write_report (markdown + SARIF on disk) ------------------------

def test_write_report_writes_cwe_to_both_files(tmp_path, monkeypatch):
    import c0mr4de.tools.report as report_tool
    monkeypatch.setattr(report_tool, "WORKSPACE", tmp_path)
    findings = [_f(cwe="CWE-89"), _f(title="Race", category="Race", claim="race_condition")]
    msg = report_tool.write_report("example.test", json.dumps(findings))
    assert "Report written" in msg
    md = next(tmp_path.glob("*.md")).read_text(encoding="utf-8")
    sarif = json.loads(next(tmp_path.glob("*.sarif")).read_text(encoding="utf-8"))
    assert "[CWE-89]" in md and "[CWE-367]" in md
    taxa = [t["id"] for t in sarif["runs"][0]["taxonomies"][0]["taxa"]]
    assert taxa == ["89", "362", "367"]


def test_tool_description_and_reporter_prompt_mention_cwe():
    from c0mr4de.hivemind.agents import REPORTER
    from c0mr4de.tools.report import TOOLS
    assert "cwe" in TOOLS[0].description
    assert "cwe" in REPORTER.system


# --- end to end: Verdict -> Blackboard -> merge -> SARIF --------------------

def test_end_to_end_verdict_to_sarif():
    from c0mr4de.sarifgen import generate_sarif
    v = Verdict("CONFIRMED", "auto", technique="sqli", detail="https://x.test/item?id=1")
    out = merge([_board(v.to_text()), _board(v.to_text())])
    entry = out.confirmed[0]
    assert "[CWE-89]" in out.brief()
    finding = {"title": "SQLi", "severity": "high", "category": "sqli", "verified": True,
               "cwe": entry["cwe"]}
    run = json.loads(generate_sarif("x.test", [finding]))["runs"][0]
    assert run["results"][0]["taxa"][0]["id"] == "89"
    assert "external/cwe/cwe-089" in run["tool"]["driver"]["rules"][0]["properties"]["tags"]
