"""Web endpoints for the Continuous Scan panel (scheduler) and the review queue.
Thin wiring tests only - scheduler.py and reviewqueue.py already have their own
unit tests for the actual logic; this just confirms the routes delegate correctly
and return the right shape."""
from fastapi.testclient import TestClient

import c0mr4de.reviewqueue as rq
import c0mr4de.scheduler as sch
import c0mr4de.web.app as webapp

client = TestClient(webapp.app)


def _reset_scheduler():
    if sch._state["running"]:
        sch.stop()
    sch._state.update(running=False, last_run={}, thread=None, stop_evt=None)


def test_schedule_status_shape(monkeypatch):
    _reset_scheduler()
    monkeypatch.setattr(sch, "_load_programs", lambda: [{"name": "p", "enabled": False}])
    r = client.get("/schedule/status")
    assert r.status_code == 200
    j = r.json()
    assert j["running"] is False
    assert j["programs"] == [{"name": "p", "enabled": False, "last_run": None, "due": False, "error": None}]


def test_schedule_start_stop_round_trip(monkeypatch):
    _reset_scheduler()
    monkeypatch.setattr(sch, "_load_programs", lambda: [])
    try:
        assert client.post("/schedule/start").json() == {"status": "started"}
        assert client.get("/schedule/status").json()["running"] is True
    finally:
        assert client.post("/schedule/stop").json() == {"status": "stopped"}


def test_review_queue_list_and_mark(monkeypatch, tmp_path):
    monkeypatch.setattr(rq, "_PATH", tmp_path / "review-queue.json")
    rid = rq.add("report-x.md", "prog", "http://t", 3)

    j = client.get("/review-queue").json()
    assert len(j["items"]) == 1 and j["items"][0]["id"] == rid

    r = client.post(f"/review-queue/{rid}/mark", json={"decision": "reviewed"})
    assert r.json() == {"ok": True, "message": "marked reviewed"}
    assert rq.list_pending() == []


def test_review_queue_mark_unknown_id(monkeypatch, tmp_path):
    monkeypatch.setattr(rq, "_PATH", tmp_path / "review-queue.json")
    r = client.post("/review-queue/not-real/mark", json={"decision": "reviewed"})
    j = r.json()
    assert j["ok"] is False and "no queued item" in j["message"]
