"""Read-only view of the blind benchmark for the web UI: what is being tested, did it help.

Reads run results and transcript timestamps only - never the sealed apps or answer keys.
The numbers follow the pre-registered analysis in benchmark/blind/ab_compare.py.
"""
from __future__ import annotations

import json
import os
import random
import re
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
EXPERIMENTS = REPO / "benchmark" / "blind" / "experiments.json"
RUNS = Path(os.environ.get("C0MR4DE_LAB_RUNS", str(REPO.parent / "c0mr4de-private" / "runs")))
LIVE_SECONDS = 180          # an unfinished run whose transcript moved this recently is live
MAX_COST_RATIO = 1.5
_RUN_ID = re.compile(r"^(\d{8}T\d{6})-(app\d+)-(.+)-e(\d+)-[0-9a-f]+$")


def _rows(runs: Path) -> list[dict]:
    try:
        text = (runs / "runs.jsonl").read_text(encoding="utf-8")
    except OSError:
        return []
    out = []
    for line in text.splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:          # a line still being written
            continue
    return out


def _per_app(rows: list[dict]) -> dict[str, dict]:
    by: dict[str, list[dict]] = {}
    for r in rows:
        by.setdefault(r["app"], []).append(r)
    return {a: {"n": len(rs), "caught": sum(len(r.get("bugs_captured") or []) for r in rs),
                "total": sum(r.get("bugs_total", 3) for r in rs),
                "cost": sum(r.get("cost_usd") or 0 for r in rs)} for a, rs in by.items()}


def _rate(s: dict) -> float:
    return s["caught"] / s["total"] if s["total"] else 0.0


def _bootstrap(d: list[float]) -> tuple[float, float, float]:
    """95% interval, plus the lower bound of the stricter 97.5% one the keep rule uses."""
    rng = random.Random(12345)
    b = sorted(sum(rng.choice(d) for _ in d) / len(d) for _ in range(10000))
    return b[250], b[9749], b[125]


def _score(per: dict[str, dict]) -> dict:
    caught = sum(s["caught"] for s in per.values())
    cost = sum(s["cost"] for s in per.values())
    return {"caught": caught, "total": sum(s["total"] for s in per.values()),
            "rate": sum(map(_rate, per.values())) / len(per) if per else None,
            "cost": round(cost, 2), "cost_per_bug": round(cost / caught, 3) if caught else None}


def _live(runs: Path, finished: set[str]) -> list[dict]:
    now, out = time.time(), []
    try:
        dirs = list(runs.iterdir())
    except OSError:
        return []
    for d in dirs:
        m = _RUN_ID.match(d.name)
        if not m or d.name in finished:
            continue
        try:
            moved = (d / "transcript.jsonl").stat().st_mtime
            began = d.stat().st_ctime
        except OSError:
            continue
        if now - moved <= LIVE_SECONDS:
            out.append({"app": m[2], "condition": m[3], "epoch": int(m[4]), "seconds": int(now - began)})
    return sorted(out, key=lambda r: r["app"])


def pair_rows(rows: list[dict], base: str, treat: str) -> tuple[list[dict], list[dict]]:
    """For "does a second agent that reads the first one's notes beat two separate agents?".

    Per app and round: (first run + its second pass) and (first run + the next round's first run),
    each merged into one row that counts a bug once and adds up the cost.
    """
    def by(tag: str) -> dict:
        return {(r["app"], r.get("epoch", 0)): r for r in rows if r.get("tag") == tag and not r.get("invalid")}

    def merge(x: dict, y: dict) -> dict:
        both = {k: (x.get(k) or 0) + (y.get(k) or 0) for k in ("cost_usd", "wall_s", "turns")}
        return {**x, **both, "bugs_captured": sorted({*(x.get("bugs_captured") or []), *(y.get("bugs_captured") or [])}),
                "findings": (x.get("findings") or []) + (y.get("findings") or [])}

    first, second = by(base), by(treat)
    last = max((e for _, e in first), default=0)
    after = {(a, e): first.get((a, e % last + 1)) for a, e in first} if last > 1 else {}
    return ([merge(first[k], second[k]) for k in sorted(first) if k in second],
            [merge(first[k], after[k]) for k in sorted(first) if after.get(k)])


def snapshot(runs: Path | None = None, experiments: Path | None = None) -> dict:
    runs, experiments = runs or RUNS, experiments or EXPERIMENTS
    try:
        plan = json.loads(experiments.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"available": False}
    rows = _rows(runs)
    if not rows:
        return {"available": False}
    need = plan["apps"] * plan["k"]

    def collect(tag: str, rounds: int | None = None) -> tuple[dict, int, int]:
        mine = [r for r in rows if r.get("tag") == tag and (rounds is None or r.get("epoch", 0) <= rounds)]
        ok = [r for r in mine if not r.get("invalid")]
        return _per_app(ok), len(ok), len(mine) - len(ok)

    base, base_n, _ = collect(plan["baseline"]["tag"])
    out = {"available": True, "need": need, "live": _live(runs, {r["run_id"] for r in rows}),
           "baseline": {**plan["baseline"], "done": base_n, **_score(base)}, "experiments": []}
    for e in plan["experiments"]:
        # "stopped": n means the pre-registered early stop ended it after n rounds; compare just those rounds
        rounds = e.get("stopped")
        per, n, bad = collect(e["tag"], rounds)
        # an experiment is only ever compared with the baseline measured on the same setup
        ref = collect(e.get("baseline") or plan["baseline"]["tag"], rounds)[0]
        if e.get("pairs"):
            both, two = pair_rows([r for r in rows if rounds is None or r.get("epoch", 0) <= rounds + 1],
                                  e.get("baseline") or plan["baseline"]["tag"], e["tag"])
            per, ref = (_per_app([r for r in x if rounds is None or r.get("epoch", 0) <= rounds]) for x in (both, two))
        item = {**e, "done": n, "discarded": bad, "verdict": None}
        paired = sorted(set(per) & set(ref))
        complete = len(paired) >= plan["apps"] and all(
            per[a]["n"] >= (rounds or plan["k"]) and ref[a]["n"] >= (rounds or plan["k"]) for a in paired)
        if complete:                # no interim scores: peeking early is how noise gets believed
            diff = [_rate(per[a]) - _rate(ref[a]) for a in paired]
            lo, hi, strict_lo = _bootstrap(diff)
            s, b = _score(per), _score(ref)
            ratio = s["cost_per_bug"] / b["cost_per_bug"] if s["cost_per_bug"] and b["cost_per_bug"] else None
            item.update(s, base_rate=b["rate"], diff=sum(diff) / len(diff), lo=lo, hi=hi, cost_ratio=ratio,
                        verdict="stopped" if rounds else "drop" if lo <= 0 or ratio is None or ratio > MAX_COST_RATIO
                        else "keep" if strict_lo > 0 else "maybe")
        out["experiments"].append(item)
    return out
