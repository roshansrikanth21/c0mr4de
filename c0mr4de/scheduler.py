"""Continuous scheduler: loops over config/programs.yaml and runs the hivemind
against each ENABLED program's targets one at a time, on its own cadence
(min_hours_between_runs), then registers whatever report comes out with the review
queue (c0mr4de/reviewqueue.py) instead of leaving it as a bare file.

Programs run strictly SEQUENTIALLY, never concurrently with each other:
c0mr4de.scope is global module state (see scope.py), so two programs running at once
would race on it. Each tick replaces the scope directly via scope.set_scope(...) -
never scope.clear_scope() first, since a cleared-but-not-yet-set gap FAILS OPEN
(scope.check() treats "no scope set" as "nothing blocked").

No specific program is pre-populated anywhere in this repo - see
config/programs.example.yaml and docs/DEPLOY-cloud-2026-12-13.md."""
from __future__ import annotations

import threading
import time
from pathlib import Path

import yaml

from c0mr4de import scope
from c0mr4de.reviewqueue import add as queue_add
from c0mr4de.tools.files import WORKSPACE

REPO = Path(__file__).resolve().parent.parent
PROGRAMS_PATH = REPO / "config" / "programs.yaml"

_state = {"running": False, "last_run": {}, "errors": {}, "thread": None, "stop_evt": None}


def _load_programs() -> list[dict]:
    try:
        doc = yaml.safe_load(PROGRAMS_PATH.read_text(encoding="utf-8")) or {}
    except FileNotFoundError:
        return []
    programs = (doc.get("programs") or []) if isinstance(doc, dict) else None
    if not isinstance(programs, list) or not all(
            isinstance(p, dict) and p.get("name") and isinstance(p.get("min_hours_between_runs", 24), (int, float))
            for p in programs):
        raise ValueError("'programs' has to be a list of programs, each with a name and, if given, a number for "
                         "min_hours_between_runs")
    return programs


def _due(program: dict) -> bool:
    if not program.get("enabled"):
        return False
    last = _state["last_run"].get(program["name"], 0)
    hours = program.get("min_hours_between_runs", 24)
    return time.time() - last >= hours * 3600


def _next_due(programs: list[dict]) -> dict | None:
    return next((p for p in programs if _due(p)), None)


def _run_one(program: dict, on_event=None) -> None:
    """Run the hivemind against every target in one program, sequentially, under
    that program's own scope - then queue whatever report comes out of each."""
    from c0mr4de.hivemind.orchestrator import Hivemind

    name = program["name"]
    try:
        if not program.get("in_scope"):
            raise ValueError("in_scope is empty")   # setting an empty scope would unblock every host
        scope.set_scope(in_scope=program["in_scope"], out_of_scope=program.get("out_of_scope") or [],
                        focus=f"Continuous scheduled scan of program '{name}'.")
        targets = [t for t in program["in_scope"] if scope.check(t) == "in"]   # not *.example.com, a range or an exclusion
        if not targets:
            raise ValueError("nothing to start from: in_scope needs a single host that is not excluded")
    except Exception:
        _state["last_run"][name] = time.time()   # always first in line, it would hold up the programs after it
        raise
    for target in targets:
        bb = Hivemind(on_event=on_event).run(target, f"Authorized scan of {target} for program '{name}'.")
        counts = bb.counts()
        if counts["confirmed"]:
            reports = sorted(WORKSPACE.glob("report-*.md"), key=lambda f: f.stat().st_mtime)
            if reports:
                queue_add(reports[-1].name, name, target, counts["confirmed"])
    _state["last_run"][name] = time.time()


def _loop(stop_evt: threading.Event, on_event=None, poll_seconds: int = 300) -> None:
    while not stop_evt.is_set():
        name = None
        try:
            if program := _next_due(_load_programs()):
                name = program["name"]
                _run_one(program, on_event=on_event)
            _state["errors"].pop(name, None)
        except Exception as exc:  # noqa: BLE001 - one bad program or a broken file must not kill the scheduler
            _state["errors"][name] = str(exc)
            if on_event:
                on_event("scheduler_error", {"program": name, "error": str(exc)})
        stop_evt.wait(poll_seconds)


def start(on_event=None, poll_seconds: int = 300) -> str:
    if _state["running"]:
        return "already running"
    stop_evt = threading.Event()
    t = threading.Thread(target=_loop, args=(stop_evt, on_event, poll_seconds), daemon=True)
    _state.update(running=True, thread=t, stop_evt=stop_evt)
    t.start()
    return "started"


def stop() -> str:
    if not _state["running"]:
        return "not running"
    _state["stop_evt"].set()
    _state.update(running=False, thread=None, stop_evt=None)
    return "stopped"


def status() -> dict:
    programs, error = [], None
    try:
        programs = _load_programs()
    except Exception as exc:  # noqa: BLE001 - show what is wrong with the file instead of failing
        error = f"config/{PROGRAMS_PATH.name}: {exc}"
    return {
        "running": _state["running"], "error": error,
        "programs": [
            {"name": p.get("name"), "enabled": bool(p.get("enabled")),
             "last_run": _state["last_run"].get(p.get("name")), "due": _due(p),
             "error": _state["errors"].get(p["name"])}
            for p in programs
        ],
    }
