"""Review queue: every report the scheduler (c0mr4de/scheduler.py) produces lands
here as a pending item instead of sitting in workspace/ unflagged - this IS the
"draft and queue for manual review" behavior. Nothing in this module ever reaches a
bug-bounty platform's API or submits anything anywhere; actual submission stays a
manual action the operator takes on the platform itself. File-backed, same spirit as
c0mr4de/mcp/gate.py's approval store, kept simpler here since a queued report doesn't
expire or need single-use consumption - it just waits for a human decision."""
from __future__ import annotations

import json
import time

from c0mr4de.tools.files import WORKSPACE

_PATH = WORKSPACE / "review-queue.json"
_DECISIONS = ("reviewed", "dismissed")


def _load() -> list[dict]:
    try:
        return json.loads(_PATH.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - missing/corrupt file -> start fresh, never crash
        return []


def _save(items: list[dict]) -> None:
    WORKSPACE.mkdir(parents=True, exist_ok=True)
    _PATH.write_text(json.dumps(items, indent=2), encoding="utf-8")


def add(report_file: str, program: str, target: str, confirmed_count: int) -> str:
    """Register a freshly-written report as pending manual review. Returns its id."""
    items = _load()
    rid = f"rq-{int(time.time())}-{len(items)}"
    items.append({
        "id": rid, "report_file": report_file, "program": program, "target": target,
        "confirmed_count": confirmed_count, "status": "pending", "created": time.time(),
    })
    _save(items)
    return rid


def list_pending() -> list[dict]:
    return [i for i in _load() if i.get("status") == "pending"]


def list_all() -> list[dict]:
    return sorted(_load(), key=lambda i: i.get("created", 0), reverse=True)


def mark(review_id: str, decision: str) -> tuple[bool, str]:
    """decision: 'reviewed' (you've looked at it - ready for you to submit by hand on
    the platform yourself) or 'dismissed' (not worth submitting after all)."""
    if decision not in _DECISIONS:
        return False, f"unknown decision '{decision}' - must be one of: {', '.join(_DECISIONS)}"
    items = _load()
    for i in items:
        if i.get("id") == review_id:
            if i.get("status") != "pending":
                return False, f"'{review_id}' is already {i['status']}"
            i["status"] = decision
            i[f"{decision}_at"] = time.time()
            _save(items)
            return True, f"marked {decision}"
    return False, f"no queued item '{review_id}'"
