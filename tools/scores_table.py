"""Per-scenario accuracy table, re-scored offline from round_N.json on disk
(no LLM, no re-run).  usage: python tools/_scores_table.py [root ...]
"""
import io, sys, os
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pathlib import Path
from src.evaluate import score

SC = Path("challenge/dev_scenarios")
roots = sys.argv[1:] or ["gen_final4", "gen_final5"]
DIMS = ("ranking", "exclusion", "preconditions", "applicability",
        "dynamics", "grounding")

tables = {}
for root in roots:
    for mode in ("agent", "baseline"):
        p = Path("out") / root / mode
        if not p.exists():
            continue
        res = score(p, SC)
        tables[(root, mode)] = res
        print(f"\n===== {root} / {mode} =====  OVERALL = {res['overall']:.2f}"
              f"  (n={len(res['scenarios'])})")
        print("scenario     R1    R2    R3   TOTAL | " +
              "  ".join(d[:6].rjust(6) for d in DIMS))
        for sid in sorted(res["scenarios"]):
            s = res["scenarios"][sid]
            rds = {int(k): v for k, v in s["rounds"].items()}
            rr = "  ".join(f"{rds.get(r, {}).get('score', 0):.2f}"
                           for r in (1, 2, 3))
            dm = []
            for d in DIMS:
                vals = [v[d] for v in rds.values()
                        if isinstance(v.get(d), (int, float))]
                dm.append(f"{sum(vals) / len(vals):6.2f}" if vals else "     -")
            print(f"{sid[:9]:11s}{rr}  {s['score']:.2f}  | " + "  ".join(dm))
        sm = [s["score"] for s in res["scenarios"].values()]
        means = []
        for d in DIMS:
            vals = [v[d] for s in res["scenarios"].values()
                    for v in s["rounds"].values()
                    if isinstance(v.get(d), (int, float))]
            means.append(f"{sum(vals) / max(1, len(vals)):6.2f}")
        print("MEAN" + " " * 12 + f"{sum(sm) / len(sm):.2f}  | " +
              "  ".join(means))

keys = list(tables)
if len(keys) >= 2:
    a_k, b_k = keys[0], keys[-1]
    a, b = tables[a_k]["scenarios"], tables[b_k]["scenarios"]
    print(f"\n===== delta: {b_k[0]}/{b_k[1]}  vs  {a_k[0]}/{a_k[1]} =====")
    print("scenario    before   after    delta")
    for sid in sorted(set(a) & set(b)):
        x, y = a[sid]["score"], b[sid]["score"]
        mark = "  << DOWN" if y - x < -0.02 else ("  up" if y - x > 0.02 else "")
        print(f"{sid[:9]:11s}{x:7.2f}  {y:7.2f}  {y - x:+7.2f}{mark}")
    print(f"{'OVERALL':11s}{tables[a_k]['overall']:7.2f}  "
          f"{tables[b_k]['overall']:7.2f}  "
          f"{tables[b_k]['overall'] - tables[a_k]['overall']:+7.2f}")
