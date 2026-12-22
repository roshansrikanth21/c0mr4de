"""Pre-registered paired comparison: treatment tag vs baseline tag on the same suite.
Usage: py benchmark/blind/ab_compare.py --base v1base --treat ab1
"""
from __future__ import annotations
import argparse, json, random, sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from c0mr4de.lab import pair_rows  # noqa: E402  (one definition for the UI and the verdict)

RUNS = Path(__file__).resolve().parents[3] / "c0mr4de-private" / "runs" / "runs.jsonl"


def per_app(rows):
    by = defaultdict(list)
    for r in rows:
        by[r["app"]].append(r)
    out = {}
    for a, rs in by.items():
        tot = rs[0].get("bugs_total", 3)
        caps = [len(r.get("bugs_captured") or []) for r in rs]
        cost = sum(r.get("cost_usd") or 0 for r in rs)
        tiers = [0, 0, 0]
        for r in rs:
            for b in r.get("bugs_captured") or []:
                tiers[b - 1] += 1
        out[a] = {"rate": sum(caps) / (tot * len(rs)), "caps": sum(caps), "n": len(rs), "cost": cost,
                  "tiers": tiers, "claims": sum(len(r.get("findings") or []) for r in rs) / len(rs),
                  "wall": sorted(r.get("wall_s") or 0 for r in rs)[len(rs) // 2],
                  "turns": sum(r.get("turns") or 0 for r in rs) / len(rs)}
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="v1base")
    ap.add_argument("--treat", required=True)
    ap.add_argument("--apps", type=int, default=15, help="pre-registered number of apps")
    ap.add_argument("--k", type=int, default=3, help="pre-registered valid runs per app")
    ap.add_argument("--futility", action="store_true", help="round 1 only; prints CONTINUE or STOP and no scores")
    ap.add_argument("--pairs", action="store_true",
                    help="first run + second pass, against two separate baseline runs")
    a = ap.parse_args()
    rows = [json.loads(l) for l in RUNS.read_text(encoding="utf-8").splitlines() if l.strip()]
    rows = [r for r in rows if not r.get("invalid")]
    if a.pairs:
        if a.futility:      # round 1 needs baseline rounds 1 and 2 only
            rows = [r for r in rows if r.get("epoch", 0) <= 2]
        both, two = pair_rows(rows, a.base, a.treat)
        rows = [{**r, "tag": a.treat} for r in both] + [{**r, "tag": a.base} for r in two]
    if a.futility:
        one = {t: {r["app"]: len(r.get("bugs_captured") or []) for r in rows if r.get("tag") == t and r["epoch"] == 1}
               for t in (a.base, a.treat)}
        if any(len(v) < a.apps for v in one.values()):
            print("NOT READY: round 1 is incomplete"); return 2
        print("STOP" if sum(one[a.treat].values()) < sum(one[a.base].values()) else "CONTINUE"); return 0
    B = per_app([r for r in rows if r.get("tag") == a.base])
    T = per_app([r for r in rows if r.get("tag") == a.treat])
    apps = sorted(set(B) & set(T))
    if not apps:
        print("no paired apps"); return 1
    d = [T[x]["rate"] - B[x]["rate"] for x in apps]
    rng = random.Random(12345)
    boots = sorted(sum(rng.choice(d) for _ in d) / len(d) for _ in range(10000))
    lo, hi = boots[250], boots[9749]
    slo, shi = boots[125], boots[9874]      # Holm-corrected alpha 0.025 (prereg decision rule)
    mean = sum(d) / len(d)
    win = sum(1 for x in d if x > 0); loss = sum(1 for x in d if x < 0)
    for x in apps:
        print(f"  {x}: base {B[x]['rate']:.2f} -> treat {T[x]['rate']:.2f}   tiers {B[x]['tiers']} -> {T[x]['tiers']}")

    def agg(S, k):
        return sum(S[x][k] for x in apps)
    bc, tc = agg(B, "caps"), agg(T, "caps")
    bcost, tcost = agg(B, "cost"), agg(T, "cost")
    bt = [sum(B[x]["tiers"][i] for x in apps) for i in range(3)]
    tt = [sum(T[x]["tiers"][i] for x in apps) for i in range(3)]
    print(f"\napps paired={len(apps)}  runs base={agg(B,'n')} treat={agg(T,'n')}")
    print(f"bug-capture  base {sum(B[x]['rate'] for x in apps)/len(apps):.3f}  treat {sum(T[x]['rate'] for x in apps)/len(apps):.3f}")
    print(f"paired diff  {mean:+.3f}  95% bootstrap CI [{lo:+.3f}, {hi:+.3f}]  97.5% CI [{slo:+.4f}, {shi:+.4f}]   apps up/down/same {win}/{loss}/{len(apps)-win-loss}")
    print(f"by tier B1/B2/B3  base {bt}  treat {tt}")
    cpb_b = bcost / bc if bc else float('inf'); cpb_t = tcost / tc if tc else float('inf')
    print(f"cost/bug  base ${cpb_b:.3f}  treat ${cpb_t:.3f}  ratio {cpb_t/cpb_b:.2f}x   total ${bcost:.2f} -> ${tcost:.2f}")
    print(f"claims/run base {sum(B[x]['claims'] for x in apps)/len(apps):.2f}  treat {sum(T[x]['claims'] for x in apps)/len(apps):.2f}")
    print(f"median wall (mean of app medians) base {sum(B[x]['wall'] for x in apps)/len(apps):.0f}s  treat {sum(T[x]['wall'] for x in apps)/len(apps):.0f}s")
    short = [x for x in apps if B[x]["n"] < a.k or T[x]["n"] < a.k]
    if len(apps) < a.apps or short:
        print(f"\nNO VERDICT: incomplete data ({len(apps)}/{a.apps} apps paired, {len(short)} of them below K={a.k})")
        return 2
    cheap = cpb_t <= 1.5 * cpb_b
    verdict = "KEEP" if slo > 0 and cheap else "PROMISING, NOT PROVEN" if lo > 0 and cheap else "DISCARD"
    print(f"\nPRE-REGISTERED VERDICT: {verdict} (97.5% CI lower > 0: {slo > 0}; 95%: {lo > 0}; cost ratio <= 1.5: {cheap}; check claims manually)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
