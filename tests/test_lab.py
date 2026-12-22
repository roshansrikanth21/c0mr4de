import json

from c0mr4de import lab


def _setup(tmp_path, treat_runs, treat_caught, k=3):
    plan = {"apps": 2, "k": k, "baseline": {"tag": "b", "title": "B", "what": ""},
            "experiments": [{"tag": "t", "title": "T", "what": ""}]}
    (tmp_path / "e.json").write_text(json.dumps(plan))
    rows = []
    for tag, n, caught in (("b", k, [1]), ("t", treat_runs, treat_caught)):
        for app in ("app1", "app2"):
            for e in range(n):
                rows.append({"run_id": f"{tag}{app}{e}", "tag": tag, "app": app, "epoch": e, "bugs_total": 3,
                             "bugs_captured": caught, "cost_usd": 0.1})
    rows.append({"run_id": "x", "tag": "t", "app": "app1", "invalid": "rate-limit/usage-limit"})
    (tmp_path / "runs.jsonl").write_text("\n".join(map(json.dumps, rows)) + '\n{"half')
    return lab.snapshot(tmp_path, tmp_path / "e.json")


def test_incomplete_experiment_shows_progress_but_no_score(tmp_path):
    e = _setup(tmp_path, 1, [1, 2, 3])["experiments"][0]
    assert (e["done"], e["discarded"], e["verdict"]) == (2, 1, None)
    assert "rate" not in e and "diff" not in e


def test_verdicts(tmp_path):
    e = _setup(tmp_path, 3, [1, 2])["experiments"][0]
    assert e["verdict"] == "keep" and abs(e["diff"] - 1 / 3) < 1e-9
    assert _setup(tmp_path, 3, [1])["experiments"][0]["verdict"] == "drop"
    assert _setup(tmp_path, 3, [])["experiments"][0]["verdict"] == "drop"   # nothing caught: no cost ratio


def test_live_runs_are_the_unfinished_ones(tmp_path):
    _setup(tmp_path, 1, [1])
    d = tmp_path / "20261222T010203-app07-ledger-cli-e2-ab12"
    d.mkdir()
    (d / "transcript.jsonl").write_text("")
    live = lab.snapshot(tmp_path, tmp_path / "e.json")["live"]
    assert [(r["app"], r["condition"], r["epoch"]) for r in live] == [("app07", "ledger-cli", 2)]


def test_no_benchmark_on_this_machine(tmp_path):
    assert lab.snapshot(tmp_path / "none", tmp_path / "none.json") == {"available": False}


def test_a_narrow_win_is_only_promising(tmp_path, monkeypatch):
    monkeypatch.setattr(lab, "_bootstrap", lambda d: (0.007, 0.19, -0.0001))
    assert _setup(tmp_path, 3, [1, 2])["experiments"][0]["verdict"] == "maybe"


def test_an_experiment_can_name_its_own_baseline(tmp_path):
    _setup(tmp_path, 3, [1, 2])
    plan = json.loads((tmp_path / "e.json").read_text())
    plan["experiments"][0]["baseline"] = "t"            # compared with itself: no difference
    (tmp_path / "e.json").write_text(json.dumps(plan))
    e = lab.snapshot(tmp_path, tmp_path / "e.json")["experiments"][0]
    assert e["diff"] == 0 and e["verdict"] == "drop" and abs(e["base_rate"] - 2 / 3) < 1e-9


def test_an_early_stop_is_never_a_win(tmp_path):
    e = _setup(tmp_path, 3, [1, 2])["experiments"][0]
    assert e["verdict"] == "keep"
    plan = json.loads((tmp_path / "e.json").read_text())
    plan["experiments"][0]["stopped"] = 1
    (tmp_path / "e.json").write_text(json.dumps(plan))
    rows = [json.loads(x) for x in (tmp_path / "runs.jsonl").read_text().splitlines()[:-1]]
    for r in rows:
        r["epoch"] = r.get("epoch", 0) + 1              # real runs count rounds from 1
    (tmp_path / "runs.jsonl").write_text("\n".join(map(json.dumps, rows)))
    e = lab.snapshot(tmp_path, tmp_path / "e.json")["experiments"][0]
    assert (e["verdict"], e["done"], e["total"]) == ("stopped", 2, 6)


def _run(tag, app, epoch, caught, **kw):
    return {"run_id": f"{tag}{app}{epoch}", "tag": tag, "app": app, "epoch": epoch, "bugs_total": 3,
            "bugs_captured": caught, "cost_usd": 0.1, **kw}


def test_second_pass_is_compared_with_two_separate_runs(tmp_path):
    rows = [_run("b", a, e, [1] if e < 3 else [2]) for a in ("app1", "app2") for e in (1, 2, 3)]
    rows += [_run("s", a, e, [1, 3]) for a in ("app1", "app2") for e in (1, 2, 3)]
    rows.append(_run("s", "app1", 1, [1, 2, 3], invalid="rate-limit"))
    both, two = lab.pair_rows(rows, "b", "s")
    assert [r["bugs_captured"] for r in both[:3]] == [[1, 3], [1, 3], [1, 2, 3]]
    assert [r["bugs_captured"] for r in two[:3]] == [[1], [1, 2], [1, 2]]       # rounds 1+2, 2+3, 3+1
    assert all(abs(r["cost_usd"] - 0.2) < 1e-9 for r in both + two)
    plan = {"apps": 2, "k": 3, "baseline": {"tag": "b", "title": "B", "what": ""},
            "experiments": [{"tag": "s", "title": "S", "what": "", "pairs": True}]}
    (tmp_path / "e.json").write_text(json.dumps(plan))
    (tmp_path / "runs.jsonl").write_text("\n".join(map(json.dumps, rows)))
    e = lab.snapshot(tmp_path, tmp_path / "e.json")["experiments"][0]
    assert (e["done"], e["caught"], e["verdict"]) == (6, 14, "keep")
    assert abs(e["base_rate"] - 5 / 9) < 1e-9 and abs(e["diff"] - 2 / 9) < 1e-9


def test_second_pass_has_no_score_until_every_round_is_in():
    rows = [_run("b", "app1", 1, [1]), _run("s", "app1", 1, [2])]
    both, two = lab.pair_rows(rows, "b", "s")
    assert len(both) == 1 and two == []         # one baseline round: nothing to compare with yet
