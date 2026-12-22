"""The benchmark runner's own guarantees: a clean agent, and no secrets passed from one run to the next."""
import importlib.util
import json
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "benchmark" / "blind" / "run_blind.py"


@pytest.fixture
def rb(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("run_blind_under_test", SRC)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    monkeypatch.setattr(m, "RUNS_DIR", tmp_path)
    monkeypatch.setattr(m, "RUNS_JSONL", tmp_path / "runs.jsonl")
    return m


def test_the_agent_never_gets_the_owners_instructions(rb):
    assert rb.CLEAN_ENV["CLAUDE_CODE_DISABLE_CLAUDE_MDS"] == "1"
    assert rb.CLEAN_ENV["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] == "1"
    assert "env=CLEAN_ENV" in SRC.read_text(encoding="utf-8")


def test_second_pass_gets_the_right_report_without_secrets(rb, tmp_path, monkeypatch):
    monkeypatch.setattr(rb, "NOTES_FROM", "first")
    rows = []
    for rid, epoch, invalid, text in (("r0", 1, "rate-limit", "cut short"),
                                      ("r1", 1, None, "Got c0-" + "ab12" * 8 + " and a clipped c0-2b59... from {id}"),
                                      ("r2", 2, None, "other round")):
        (tmp_path / rid).mkdir()
        (tmp_path / rid / "transcript.jsonl").write_text(json.dumps({"type": "result", "result": text}))
        rows.append({"run_id": rid, "tag": "first", "app": "app21", "epoch": epoch, "invalid": invalid})
    (tmp_path / "runs.jsonl").write_text("\n".join(map(json.dumps, rows)))
    note = rb.first_report("app21", 1)
    assert note == "Got [secret] and a clipped [secret]... from {id}"
    assert note in rb.PROMPT.format(base="b", user="u", pw="p", login_type="form", login_path="/l", register_path="/r",
                                    extra="x" + rb.SECOND_PASS.format(notes=note))
    with pytest.raises(RuntimeError):
        rb.first_report("app21", 3)
