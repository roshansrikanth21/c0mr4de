"""Review queue tests. This queue IS the "draft and queue for manual review"
behavior the scheduler promises - so these assert a freshly-added item is pending
and visible, marking it is a one-way door (no re-marking an already-decided item),
and nothing here ever reaches out to a bug-bounty platform (there is no such call
in this module at all - mark() only ever flips a status field)."""
import c0mr4de.reviewqueue as rq


def _isolate(monkeypatch, tmp_path):
    monkeypatch.setattr(rq, "_PATH", tmp_path / "review-queue.json")


def test_add_is_pending_and_listed(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    rid = rq.add("report-x-2026-12-13.md", "example-local-juiceshop", "http://localhost:3000", 2)
    pending = rq.list_pending()
    assert len(pending) == 1
    assert pending[0]["id"] == rid
    assert pending[0]["status"] == "pending"
    assert pending[0]["confirmed_count"] == 2


def test_mark_reviewed_removes_it_from_pending(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    rid = rq.add("report-x.md", "prog", "http://t", 1)
    ok, msg = rq.mark(rid, "reviewed")
    assert ok and "reviewed" in msg
    assert not rq.list_pending()
    assert rq.list_all()[0]["status"] == "reviewed"


def test_mark_dismissed_also_clears_pending(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    rid = rq.add("report-x.md", "prog", "http://t", 1)
    ok, _ = rq.mark(rid, "dismissed")
    assert ok
    assert not rq.list_pending()


def test_mark_twice_fails_the_second_time(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    rid = rq.add("report-x.md", "prog", "http://t", 1)
    rq.mark(rid, "reviewed")
    ok, msg = rq.mark(rid, "dismissed")
    assert not ok and "already" in msg


def test_mark_unknown_id_fails_cleanly(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    ok, msg = rq.mark("not-a-real-id", "reviewed")
    assert not ok and "no queued item" in msg


def test_mark_rejects_unknown_decision(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    rid = rq.add("report-x.md", "prog", "http://t", 1)
    ok, msg = rq.mark(rid, "submitted")   # not a real decision - this module never submits anything
    assert not ok and "unknown decision" in msg


def test_list_all_newest_first(monkeypatch, tmp_path):
    # construct explicit timestamps directly - two real add() calls can land in the
    # same time.time() tick, which would make ordering a coin flip rather than a fact.
    _isolate(monkeypatch, tmp_path)
    rq._save([
        {"id": "rq-old", "status": "pending", "created": 100},
        {"id": "rq-new", "status": "pending", "created": 200},
    ])
    ids = [i["id"] for i in rq.list_all()]
    assert ids == ["rq-new", "rq-old"]
