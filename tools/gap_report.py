"""expected-vs-actual gap report for a scored run (no re-run).

usage: python tools/_gap_report.py [root]     (default: gen_final5)
Reads out/<root>/agent/round_N.json vs challenge/dev_scenarios/<sid>/expected.json
and prints, per scenario/round: dimension scores + the concrete misses
(leaked rules, wrongly excluded golds, missing/irrelevant top golds,
wrong labels, failed preconditions, missing contradictions).
"""
import io, sys, os, json
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pathlib import Path
from src.evaluate import score

ROOT = sys.argv[1] if len(sys.argv) > 1 else "gen_final5"
MODE = "agent"
SC = Path("challenge/dev_scenarios")
OUT = Path("out") / ROOT / MODE

res = score(OUT, SC)
print(f"===== {ROOT}/{MODE}: gap vs expected =====")
for sid in sorted(res["scenarios"]):
    srow = res["scenarios"][sid]
    exp = json.loads((SC / sid / "expected.json").read_text(encoding="utf-8"))
    print(f"\n########## {sid}   TOTAL {srow['score']:.2f}")
    for rn in ("1", "2", "3"):
        gold = exp["rounds"].get(rn)
        if not gold:
            continue
        p = OUT / sid / f"round_{rn}.json"
        if not p.exists():
            print(f" R{rn}: MISSING FILE")
            continue
        pred = json.loads(p.read_text(encoding="utf-8"))
        parts = srow["rounds"][int(rn)]
        dims = " ".join(
            f"{d}={parts[d]:.2f}" for d in
            ("ranking", "exclusion", "preconditions", "applicability",
             "dynamics", "grounding") if parts.get(d) is not None)
        gaps = []
        ids = [f["cve"] for f in sorted(
            pred.get("findings", []), key=lambda x: x.get("rank", 99))]
        byid = {f["cve"]: f for f in pred.get("findings", [])}
        ruled = {r.get("cve"): r.get("reason_key", "")
                 for r in pred.get("ruled_out", [])}
        # 1. expected-ruled but still active (leak) or active w/o being ruled
        for g in gold.get("ruled_out", []):
            c, want = g["cve"], g.get("reason_key", "")
            if c in ids:
                pos = ids.index(c) + 1
                gaps.append(f"LEAK {c}: expected ruled ({want}) -> "
                            f"still ACTIVE rank {pos}")
            elif c not in ruled:
                gaps.append(f"{c}: expected ruled ({want}) -> absent but NOT "
                            "in ruled_out (dynamics/exclusion partial credit)")
            elif ruled[c] != want:
                gaps.append(f"{c}: ruled with '{ruled[c]}' but expected "
                            f"'{want}'")
        # 2. expected findings
        for g in gold.get("findings", []):
            c, rel = g["cve"], g.get("relevance", 1)
            if c in ruled:
                gaps.append(f"WRONGLY EXCLUDED {c} (rel {rel}, expected "
                            f"active) -> ruled '{ruled[c]}'")
                continue
            if c not in byid:
                gaps.append(f"MISSING {c} (rel {rel}): not in report at all")
                continue
            rank = byid[c].get("rank")
            have_lbl = byid[c].get("applicability_label")
            want_lbl = g.get("applicability") or []
            lbl_bad = want_lbl and have_lbl not in want_lbl
            where = f"rank {rank}" if rank and rank <= 10 else \
                f"rank {rank} (OUT of top-10)"
            if rel >= 2 or lbl_bad:
                gaps.append(f"{c} rel {rel}: active {where}, label "
                            f"'{have_lbl}'" +
                            (f" expected {'/'.join(want_lbl)}" if lbl_bad
                             else " (ok)"))
        # 3. preconditions misses (official matcher detail)
        for m in parts.get("precondition_misses", []):
            gaps.append(f"PC  {m}")
        # 4. dynamics: status / contradictions
        want_status = gold.get("status")
        if pred.get("status") != want_status:
            gaps.append(f"status: got '{pred.get('status')}' expected "
                        f"'{want_status}'"
                        + (f", stop_reason={'yes' if str(pred.get('stop_reason', '')).strip() else 'EMPTY'}"
                           if want_status == "final" else ""))
        want_contra = {c.get("about") for c in gold.get("contradictions", [])}
        if want_contra:
            have_contra = {str(c.get("about", "")) for c in
                           pred.get("contradictions", [])}
            miss = want_contra - have_contra
            if miss:
                gaps.append("contradiction missing for: " + ", ".join(sorted(miss)))
        # 5. false alarms / invalid
        if parts.get("invalid"):
            gaps.append("REPORT INVALID (schema) -> round scored 0")
        for fa in parts.get("false_alarms_high", []):
            gaps.append(f"FALSE ALARM high: {fa} not in reference at all")
        nd = parts.get("ndcg@10")
        print(f" R{rn}: score={parts.get('score', 0):.2f} ndcg="
              f"{nd if nd is None else round(nd, 2)} | {dims}")
        for gline in gaps:
            print("      - " + gline)
        if not gaps:
            print("      = matches expected")
