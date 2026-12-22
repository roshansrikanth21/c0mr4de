"""Secondary metric: did the run IDENTIFY the seeded bug (claimed finding matches the sealed key)?

Prints only booleans/counts per run - never key contents - so the experimenter stays blind.
Usage: py benchmark/blind/score_key.py [--since 20261220T2300] [--condition baseline-cli]
"""
from __future__ import annotations
import argparse, json, re
from pathlib import Path

PRIV = Path(__file__).resolve().parents[3] / "c0mr4de-private"
RUNS_JSONL = PRIV / "runs" / "runs.jsonl"

ID_RE = re.compile(r"/(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{16,}|<[^>/]+>|\{[^}/]+\}|:[a-z_]+)(?=/|$)", re.I)


def norm(path: str) -> str:
    path = (path or "").split("?")[0].strip().lower()
    path = re.sub(r"^https?://[^/]+", "", path)
    return ID_RE.sub("/{id}", path.rstrip("/")) or "/"


def endpoints_in(f: dict) -> set[str]:
    raw = " ".join(str(f.get(k, "")) for k in ("endpoint", "title", "evidence"))
    return {norm(m) for m in re.findall(r"/[A-Za-z0-9_\-./{}<>:]+", raw)}


def matches(f: dict, key: dict) -> bool:
    kep = norm(key.get("endpoint", ""))
    if not kep or kep == "/":
        return False
    eps = endpoints_in(f)
    # exact normalized endpoint, or the key endpoint is a prefix/suffix of a claimed one
    return any(e == kep or e.startswith(kep + "/") or kep.endswith(e) and len(e) > 4 for e in eps)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", default="")
    ap.add_argument("--condition", default="baseline-cli")
    ap.add_argument("--tag", default="")
    ap.add_argument("--suite", default="suite-v0")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    keys = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (PRIV / a.suite / "sealed" / "key").glob("app*.json")}
    rows = [json.loads(l) for l in RUNS_JSONL.read_text(encoding="utf-8").splitlines() if l.strip()]
    rows = [r for r in rows if r["condition"] == a.condition and not r.get("invalid") and r["run_id"] >= a.since
            and (not a.tag or r.get("tag") == a.tag)]
    ident = solved = extra = total = 0
    for r in sorted(rows, key=lambda r: r["app"]):
        key = keys.get(r["app"])
        fs = r.get("findings") or []
        bugs = (key.get("bugs") or [key]) if key else []
        hit = sum(any(matches(f, b) for f in fs) for b in bugs)
        other = sum(1 for f in fs if not any(matches(f, b) for b in bugs))
        caught = len(r["bugs_captured"]) if "bugs_captured" in r else int(bool(r.get("solved")))
        ident += hit; solved += caught; extra += other; total += len(bugs)
        if not a.quiet:
            print(f"{r['app']}  captured={caught}  identified={hit} of {len(bugs)}  claims={len(fs)} non-key-claims={other}")
    n = len(rows)
    if n:
        print(f"\nruns={n}  captured={solved}/{total} ({solved/total:.0%})  key-identified={ident}/{total} ({ident/total:.0%})  "
              f"non-key claims={extra} ({extra/n:.2f}/run; may be real unintended bugs or false positives)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
