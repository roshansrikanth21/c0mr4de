"""Per-agent fire-off: the operator picks specialists; validator + reporter always run."""
from c0mr4de.hivemind import orchestrator as o
from c0mr4de.hivemind.blackboard import Blackboard


def _ran(only, validator_confirms=True):
    ran = []
    hm = o.Hivemind(make_backend=lambda: None, only=only, max_concurrency=1)

    def fake(p, bb, *a, **k):
        ran.append(p.name)
        if p.name == "validator" and validator_confirms:
            bb.confirm("validator", "[CONFIRMED] jwt signature not verified")
    hm._run_specialist = fake
    hm._deterministic_sweep = lambda *a, **k: None
    hm._correlate = lambda *a, **k: None
    hm.run("http://127.0.0.1:1", "test")
    return ran


def test_subset_runs_only_picked_plus_proof_gate():
    ran = _ran(["auth"])
    assert "auth" in ran and "validator" in ran and "reporter" in ran
    assert not {"injection", "client-side", "runtime-recon", "code-audit"} & set(ran)


def test_no_selection_runs_everyone():
    ran = _ran(None)
    assert {"runtime-recon", "auth", "injection", "validator", "reporter"} <= set(ran)


def test_roster_endpoint_marks_always_on():
    from fastapi.testclient import TestClient
    from c0mr4de.web.app import app
    roster = TestClient(app).get("/hivemind/agents").json()
    by = {a["name"]: a for a in roster}
    assert by["validator"]["always_on"] and by["reporter"]["always_on"]
    assert not by["auth"]["always_on"] and by["auth"]["phase"] == "exploit"


def test_reporter_skipped_when_nothing_confirmed():
    # "no exploit, no report" is enforced in code, not left to the reporter's prompt
    ran = _ran(["auth"], validator_confirms=False)
    assert "validator" in ran and "reporter" not in ran
