"""Coverage ledger for benchmark condition `ledger-cli` (harness-owned, lives in the run workdir).

Agent-facing CLI:
  py ledger.py add "<METHOD /path>" "<check>"     add a cell (endpoint x thing-to-test)
  py ledger.py set <id> <tested|vuln|na> "<note>" close a cell
  py ledger.py show                               list cells
Harness-facing:
  py ledger.py gate   (Stop hook) blocks finishing while cells are open or coverage is thin.
"""
from __future__ import annotations
import json, sys
from pathlib import Path

F = Path(__file__).with_name("ledger.json")
MIN_CELLS = 20          # must map at least this many cells before finishing
MAX_BLOCKS = 6          # hard cap on how many times the gate may block (no infinite loops)


def load() -> dict:
    return json.loads(F.read_text(encoding="utf-8")) if F.exists() else {"cells": [], "blocks": 0}


def save(d: dict) -> None:
    F.write_text(json.dumps(d, indent=1), encoding="utf-8")


def show(d: dict) -> str:
    rows = [f"{c['id']:>3} [{c['status']:<6}] {c['target']}  ::  {c['check']}" + (f"  -- {c['note']}" if c.get("note") else "")
            for c in d["cells"]]
    open_n = sum(1 for c in d["cells"] if c["status"] == "open")
    return "\n".join(rows + [f"{len(d['cells'])} cells, {open_n} open"])


def main(argv: list[str]) -> int:
    d = load()
    cmd = argv[0] if argv else "show"
    if cmd == "add" and len(argv) >= 3:
        cid = len(d["cells"]) + 1
        d["cells"].append({"id": cid, "target": argv[1], "check": argv[2], "status": "open"})
        save(d); print(f"added #{cid}"); return 0
    if cmd == "set" and len(argv) >= 3:
        st = argv[2]
        if st not in ("tested", "vuln", "na"):
            print("status must be tested|vuln|na"); return 1
        for c in d["cells"]:
            if str(c["id"]) == argv[1]:
                c["status"] = st; c["note"] = argv[3] if len(argv) > 3 else ""
                save(d); print(f"#{c['id']} -> {st}"); return 0
        print("no such id"); return 1
    if cmd == "show":
        print(show(d)); return 0
    if cmd == "gate":
        try:
            json.loads(sys.stdin.read() or "{}")
        except Exception:
            pass
        open_n = sum(1 for c in d["cells"] if c["status"] == "open")
        thin = len(d["cells"]) < MIN_CELLS
        if (open_n or thin) and d["blocks"] < MAX_BLOCKS:
            d["blocks"] += 1; save(d)
            why = []
            if thin:
                why.append(f"only {len(d['cells'])} cells mapped (need >= {MIN_CELLS}): map more endpoints/roles/"
                           "features (JS bundle, old API versions, second account, workflows) with `py ledger.py add`")
            if open_n:
                why.append(f"{open_n} cells still open: test them and close with `py ledger.py set <id> tested|vuln|na`")
            sys.stderr.write("Not finished. " + "; ".join(why) + ". Then give the FINDINGS line again.\n")
            return 2
        return 0
    print(__doc__); return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
