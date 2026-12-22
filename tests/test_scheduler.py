"""Scheduler tests. The two things that matter most here: (1) scope is set DIRECTLY
from each program's own in_scope/out_of_scope before it runs - never cleared first,
since c0mr4de.scope is global module state and a cleared-but-not-yet-set gap fails
OPEN (scope.check() treats "no scope set" as "nothing blocked"); and (2) a run only
gets queued for review when something was actually confirmed - a quiet run should
never clutter the review queue."""
import time

import c0mr4de.scheduler as sch
from c0mr4de import scope


def _reset_state():
    if sch._state["running"]:
        sch.stop()
    sch._state.update(running=False, last_run={}, thread=None, stop_evt=None)
    scope.clear_scope()


# ---------- _due / _next_due ----------

def test_disabled_program_never_due():
    assert not sch._due({"name": "p", "enabled": False})


def test_never_run_enabled_program_is_due():
    _reset_state()
    assert sch._due({"name": "p", "enabled": True})


def test_recently_run_program_not_due():
    _reset_state()
    sch._state["last_run"]["p"] = time.time()
    assert not sch._due({"name": "p", "enabled": True, "min_hours_between_runs": 24})


def test_long_ago_run_program_is_due_again():
    _reset_state()
    sch._state["last_run"]["p"] = time.time() - 100 * 3600
    assert sch._due({"name": "p", "enabled": True, "min_hours_between_runs": 24})


def test_next_due_picks_first_due_in_order():
    _reset_state()
    programs = [{"name": "a", "enabled": False}, {"name": "b", "enabled": True},
                {"name": "c", "enabled": True}]
    assert sch._next_due(programs)["name"] == "b"


def test_next_due_none_when_nothing_due():
    _reset_state()
    assert sch._next_due([{"name": "a", "enabled": False}]) is None


# ---------- start / stop / status ----------

def test_start_stop_status_lifecycle(monkeypatch):
    _reset_state()
    monkeypatch.setattr(sch, "_load_programs", lambda: [])
    assert sch.start(poll_seconds=60) == "started"
    assert sch.start(poll_seconds=60) == "already running"
    assert sch.status()["running"] is True
    assert sch.stop() == "stopped"
    assert sch.status()["running"] is False
    assert sch.stop() == "not running"


# ---------- _run_one: scope + review-queue wiring ----------

class _FakeBB:
    def __init__(self, confirmed):
        self._confirmed = confirmed

    def counts(self):
        return {"confirmed": self._confirmed}


def _fake_hivemind(monkeypatch, confirmed):
    class FakeHivemind:
        def __init__(self, **kw):
            pass

        def run(self, target, task):
            return _FakeBB(confirmed)
    monkeypatch.setattr("c0mr4de.hivemind.orchestrator.Hivemind", FakeHivemind)


def test_run_one_sets_scope_directly_from_the_program(monkeypatch, tmp_path):
    _reset_state()
    monkeypatch.setattr(sch, "WORKSPACE", tmp_path)
    monkeypatch.setattr(sch, "queue_add", lambda *a, **k: "rq-1")
    _fake_hivemind(monkeypatch, confirmed=0)
    program = {"name": "p", "in_scope": ["http://localhost:3000"], "out_of_scope": ["evil.test"]}
    sch._run_one(program)
    assert scope.check("http://localhost:3000") == "in"
    assert scope.check("http://evil.test") == "out"
    assert scope.check("http://somewhere-else.test") == "unknown"  # fail-closed: scope IS set


def test_run_one_queues_a_report_when_something_confirmed(monkeypatch, tmp_path):
    _reset_state()
    monkeypatch.setattr(sch, "WORKSPACE", tmp_path)
    (tmp_path / "report-localhost-2026-12-13.md").write_text("# report", encoding="utf-8")
    captured = {}
    monkeypatch.setattr(sch, "queue_add", lambda report_file, program, target, n: captured.update(
        report_file=report_file, program=program, target=target, n=n))
    _fake_hivemind(monkeypatch, confirmed=2)
    program = {"name": "p", "in_scope": ["http://localhost:3000"]}
    sch._run_one(program)
    assert captured == {"report_file": "report-localhost-2026-12-13.md", "program": "p",
                         "target": "http://localhost:3000", "n": 2}
    assert sch._state["last_run"]["p"] > 0


def test_run_one_does_not_queue_when_nothing_confirmed(monkeypatch, tmp_path):
    _reset_state()
    monkeypatch.setattr(sch, "WORKSPACE", tmp_path)
    (tmp_path / "report-localhost-2026-12-13.md").write_text("# report", encoding="utf-8")
    called = []
    monkeypatch.setattr(sch, "queue_add", lambda *a, **k: called.append(1))
    _fake_hivemind(monkeypatch, confirmed=0)
    sch._run_one({"name": "p", "in_scope": ["http://localhost:3000"]})
    assert not called
