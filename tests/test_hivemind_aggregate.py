"""Multi-run aggregation: union CONFIRMED findings across runs, dedup by
(claim, technique, endpoint), track reproducibility, report once."""
from c0mr4de.hivemind import orchestrator as o
from c0mr4de.hivemind.aggregate import finding_key, merge
from c0mr4de.hivemind.blackboard import Blackboard

JWT = ("[CONFIRMED] claim: jwt  technique: signature not verified (privilege escalation)\n"
       "evidence:\n  - original token: HTTP 402\nreproduce:\ncurl -X GET 'http://127.0.0.1:8899/premium' -H 'Authorization: Bearer x'")
JWT_OTHER_RUN = JWT.replace("HTTP 402", "HTTP 403").replace("Bearer x", "Bearer y")
SQLI = "[CONFIRMED] claim: sqli  technique: error-based\nreproduce:\ncurl 'http://127.0.0.1:8899/search?q=1%27'"


def _bb(*confirmed, leads=()):
    bb = Blackboard(target="http://127.0.0.1:8899", objective="t")
    for c in confirmed:
        bb.confirm("validator", c)
    for l in leads:
        bb.lead("auth", l)
    return bb


def test_same_bug_different_wording_is_one_finding():
    assert finding_key(JWT) == finding_key(JWT_OTHER_RUN)
    assert finding_key(JWT) != finding_key(SQLI)


def test_query_string_ignored_but_path_matters():
    a = "[CONFIRMED] claim: sqli  technique: error-based http://h/search?q=1"
    b = "[CONFIRMED] claim: sqli  technique: error-based http://h/search?q=2"
    c = "[CONFIRMED] claim: sqli  technique: error-based http://h/login?u=1"
    assert finding_key(a) == finding_key(b) != finding_key(c)


def test_merge_unions_and_tracks_reproducibility():
    out = merge([_bb(JWT), _bb(), _bb(JWT_OTHER_RUN, SQLI)])
    by = {finding_key(c["text"]): c for c in out.confirmed}
    assert len(out.confirmed) == 2
    assert by[finding_key(JWT)]["runs"] == [1, 3] and by[finding_key(JWT)]["reproducibility"] == "2/3"
    assert by[finding_key(SQLI)]["reproducibility"] == "1/3"


def test_unconfirmed_leads_never_become_findings():
    out = merge([_bb(leads=["maybe xss on /q"]), _bb(leads=["maybe xss on /q"])])
    assert out.confirmed == [] and len(out.leads) == 1


def _hm(confirm_on_runs, runs):
    calls = {"n": 0, "reporter": 0}
    hm = o.Hivemind(make_backend=lambda: None, max_concurrency=1, only=["auth"])
    hm._deterministic_sweep = lambda *a, **k: None
    hm._correlate = lambda *a, **k: None

    def fake(p, bb, *a, **k):
        if p.name == "validator":
            calls["n"] += 1
            if calls["n"] in confirm_on_runs:
                bb.confirm("validator", JWT)
        if p.name == "reporter":
            calls["reporter"] += 1
            calls["report_bb"] = bb
    hm._run_specialist = fake
    bb = hm.run_many("http://127.0.0.1:8899", "t", runs=runs)
    return bb, calls


def test_run_many_reports_once_on_merged_findings():
    bb, calls = _hm(confirm_on_runs={2}, runs=3)       # only run 2 of 3 finds it
    assert len(bb.confirmed) == 1 and bb.confirmed[0]["reproducibility"] == "1/3"
    assert calls["reporter"] == 1                        # one report, not one per run


def test_run_many_with_nothing_confirmed_skips_report():
    bb, calls = _hm(confirm_on_runs=set(), runs=2)
    assert bb.confirmed == [] and calls["reporter"] == 0
