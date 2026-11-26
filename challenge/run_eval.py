#!/usr/bin/env python3
"""Local evaluation for the CVE-assistant challenge.

The hidden test set is scored with this same script.

Expected layout of your predictions:

    <pred_dir>/<scenario_id>/round_1.json   analysis of profile.json
    <pred_dir>/<scenario_id>/round_2.json   after observations_1.json
    <pred_dir>/<scenario_id>/round_3.json   after observations_2.json

Usage:

    python run_eval.py --scenarios dev_scenarios --pred out/agent
    python run_eval.py --scenarios dev_scenarios --pred out/agent --pred out/baseline
    python run_eval.py ... --json results.json      # machine-readable output

Only the standard library is required. If `jsonschema` is installed,
reports are also validated against report.schema.json.
"""
from __future__ import annotations

import argparse
import json
import math
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
ROUNDS = (1, 2, 3)
K = 10

# Weights used for the single summary number. The hidden-set grade also
# includes manual review (check quality, notes, design), so treat this as a guide.
WEIGHTS = {
    "ranking": 0.30,       # nDCG@10 over the reference relevance labels
    "exclusion": 0.20,     # ruled-out CVEs kept out of the active list, relevant ones kept in
    "preconditions": 0.20, # precondition status matches the reference
    "applicability": 0.10, # applicability label in the accepted set
    "dynamics": 0.10,      # status, contradictions, direction of risk changes
    "grounding": 0.10,     # every finding cites at least one traceable source
}


# --------------------------------------------------------------------------- io
def load_json(path: pathlib.Path):
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def try_schema_validator():
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return None
    schema = load_json(HERE / "report.schema.json")
    return jsonschema.Draft202012Validator(schema)


def basic_shape_errors(rep: dict) -> list[str]:
    errs = []
    for key in ("round", "status", "findings", "ruled_out", "changes", "contradictions", "usage"):
        if key not in rep:
            errs.append(f"missing '{key}'")
    for f in rep.get("findings", []):
        if not CVE_RE.match(str(f.get("cve", ""))):
            errs.append(f"bad CVE id {f.get('cve')!r}")
        if f.get("applicability_label") not in ("high", "medium", "low", "unknown"):
            errs.append(f"{f.get('cve')}: applicability_label missing or invalid")
        for c in f.get("checks", []):
            if c.get("destructive") is not False:
                errs.append(f"{f.get('cve')}: a check is not marked destructive=false")
    if len(rep.get("findings", [])) > 15:
        errs.append("more than 15 findings")
    return errs


# ---------------------------------------------------------------------- metrics
def ndcg_at_k(pred_ids: list[str], gold_rel: dict[str, int], k: int = K) -> float | None:
    ideal = sorted((r for r in gold_rel.values() if r > 0), reverse=True)[:k]
    if not ideal:
        return None
    dcg = sum((2 ** gold_rel.get(c, 0) - 1) / math.log2(i + 2) for i, c in enumerate(pred_ids[:k]))
    idcg = sum((2 ** r - 1) / math.log2(i + 2) for i, r in enumerate(ideal))
    return dcg / idcg


def match_precondition(gold_pc: dict, pred_pcs: list[dict]) -> dict | None:
    keys = [m.lower() for m in gold_pc["match_any"]]
    for p in pred_pcs:
        text = str(p.get("text", "")).lower()
        if any(k in text for k in keys):
            return p
    return None


def score_round(pred: dict, gold: dict, prev_pred: dict | None) -> dict:
    findings = sorted(pred.get("findings", []), key=lambda f: f.get("rank", 10**6))
    pred_ids = [f["cve"] for f in findings]
    pred_by_id = {f["cve"]: f for f in findings}
    pred_ruled = {r.get("cve") for r in pred.get("ruled_out", [])}

    gold_rel = {g["cve"]: g["relevance"] for g in gold.get("findings", [])}
    gold_ruled = [r["cve"] for r in gold.get("ruled_out", [])]
    out: dict = {}

    # ranking
    nd = ndcg_at_k(pred_ids, gold_rel)
    must = [c for c, r in gold_rel.items() if r >= 2]
    out["recall@10"] = (sum(c in pred_ids[:K] for c in must) / len(must)) if must else None
    if nd is None:
        # reference expects an empty active list: reward keeping it clean
        leaked = sum(c in pred_ids for c in gold_ruled)
        out["ndcg@10"] = None
        out["ranking"] = 1.0 - (leaked / len(gold_ruled) if gold_ruled else 0.0)
    else:
        out["ndcg@10"] = nd
        out["ranking"] = nd

    # exclusion
    kept_out = [c not in pred_ids for c in gold_ruled]
    explicit = [c in pred_ruled for c in gold_ruled]
    wrongly_excluded = [c for c in must if c in pred_ruled]
    excl_parts = []
    if gold_ruled:
        excl_parts.append(sum(kept_out) / len(gold_ruled))
    if must:
        excl_parts.append(1.0 - len(wrongly_excluded) / len(must))
    out["exclusion"] = sum(excl_parts) / len(excl_parts) if excl_parts else 1.0
    out["explicitly_ruled_out"] = (sum(explicit) / len(explicit)) if explicit else None
    out["wrongly_excluded"] = wrongly_excluded

    # false alarms: confident findings the reference does not list at all
    labelled = set(gold_rel) | set(gold_ruled)
    out["false_alarms_high"] = [f["cve"] for f in findings
                                if f["cve"] not in labelled and f.get("applicability_label") == "high"]

    # applicability
    app_hits, app_total = 0, 0
    for g in gold.get("findings", []):
        if g["cve"] in pred_by_id:
            app_total += 1
            app_hits += pred_by_id[g["cve"]].get("applicability_label") in g["applicability"]
    out["applicability"] = app_hits / app_total if app_total else None

    # preconditions
    pc_hits, pc_total, pc_detail = 0, 0, []
    for cve, gold_pcs in gold.get("preconditions", {}).items():
        for gpc in gold_pcs:
            pc_total += 1
            ok_states = [gpc["status"]] + gpc.get("accept", [])
            if cve in pred_by_id:
                ppc = match_precondition(gpc, pred_by_id[cve].get("preconditions", []))
                ok = ppc is not None and ppc.get("status") in ok_states
                got = ppc.get("status") if ppc else "missing"
            elif cve in pred_ruled:
                ok = "refuted" in ok_states
                got = "ruled_out"
            else:
                ok, got = False, "cve_absent"
            pc_hits += ok
            if not ok:
                pc_detail.append(f"{cve}:{gpc['key']} expected {'/'.join(ok_states)}, got {got}")
    out["preconditions"] = pc_hits / pc_total if pc_total else None
    out["precondition_misses"] = pc_detail

    # dynamics: status, contradictions, risk direction
    if gold.get("status") == "final":
        # "final" only counts when it is justified: a stated stop reason and
        # no CVE that should be ruled out still sitting in the active list.
        leaked_final = any(c in pred_ids for c in gold_ruled)
        status_ok = (pred.get("status") == "final"
                     and bool(str(pred.get("stop_reason", "")).strip())
                     and not leaked_final)
    else:
        status_ok = pred.get("status") == gold.get("status")
    dyn = [1.0 if status_ok else 0.0]
    if gold.get("contradictions"):
        abouts = {str(c.get("about", "")) for c in pred.get("contradictions", [])}
        want = {c["about"] for c in gold["contradictions"]}
        dyn.append(1.0 if (want & abouts) or any(w in a for w in want for a in abouts) else 0.0)
    for g in gold.get("findings", []):
        for flag, sign in (("risk_should_decrease", -1), ("risk_should_increase", 1)):
            if g.get(flag):
                cur = pred_by_id.get(g["cve"], {}).get("risk")
                prev = None
                if prev_pred:
                    prev = next((f.get("risk") for f in prev_pred.get("findings", []) if f.get("cve") == g["cve"]), None)
                ok = cur is not None and prev is not None and (cur - prev) * sign > 0
                dyn.append(1.0 if ok else 0.0)
    out["dynamics"] = sum(dyn) / len(dyn)

    # grounding
    grounded = [any(s.get("url") or s.get("chunk_id") for s in f.get("sources", [])) for f in findings]
    out["grounding"] = (sum(grounded) / len(grounded)) if grounded else 1.0

    out["usage"] = pred.get("usage", {})
    return out


def combine(parts: dict) -> float:
    total, wsum = 0.0, 0.0
    for name, w in WEIGHTS.items():
        v = parts.get(name)
        if v is not None:
            total += w * v
            wsum += w
    return total / wsum if wsum else 0.0


# ------------------------------------------------------------------------- main
def evaluate(scen_dir: pathlib.Path, pred_dir: pathlib.Path, validator, only_present: bool = False) -> dict:
    results = {"pred": str(pred_dir), "scenarios": {}}
    for sdir in sorted(p for p in scen_dir.iterdir() if (p / "expected.json").exists()):
        sid = sdir.name
        if only_present and not (pred_dir / sid).is_dir():
            continue
        gold = load_json(sdir / "expected.json")
        srow = {"rounds": {}, "errors": []}
        prev = None
        for r in ROUNDS:
            f = pred_dir / sid / f"round_{r}.json"
            if not f.exists():
                srow["errors"].append(f"round_{r}.json missing")
                srow["rounds"][r] = {"score": 0.0}
                prev = None
                continue
            try:
                pred = load_json(f)
            except json.JSONDecodeError as e:
                srow["errors"].append(f"round_{r}.json invalid JSON: {e}")
                srow["rounds"][r] = {"score": 0.0}
                prev = None
                continue
            errs = basic_shape_errors(pred)
            if validator is not None:
                errs += [f"schema: {e.message}" for e in validator.iter_errors(pred)]
            if errs:
                srow["errors"] += [f"round_{r}: {e}" for e in errs]
                srow["rounds"][r] = {"score": 0.0, "invalid": True}
                prev = pred
                continue
            parts = score_round(pred, gold["rounds"][str(r)], prev)
            parts["score"] = combine(parts)
            srow["rounds"][r] = parts
            prev = pred
        srow["score"] = sum(srow["rounds"][r]["score"] for r in ROUNDS) / len(ROUNDS)
        results["scenarios"][sid] = srow
    scores = [s["score"] for s in results["scenarios"].values()]
    results["overall"] = sum(scores) / len(scores) if scores else 0.0

    usage = [rd.get("usage", {}) for s in results["scenarios"].values() for rd in s["rounds"].values()]
    def tot(key):
        vals = [u.get(key) for u in usage if isinstance(u.get(key), (int, float))]
        return sum(vals) if vals else None
    results["usage_total"] = {k: tot(k) for k in ("tool_calls", "tokens", "seconds", "cost_usd")}
    return results


def fmt(v):
    return "  -  " if v is None else f"{v:5.2f}"


def print_report(res: dict, verbose: bool):
    print(f"\n== {res['pred']}")
    print(f"{'scenario':42} {'r1':>5} {'r2':>5} {'r3':>5} {'total':>6}")
    for sid, s in res["scenarios"].items():
        r = [s["rounds"][i]["score"] for i in ROUNDS]
        print(f"{sid:42} {fmt(r[0])} {fmt(r[1])} {fmt(r[2])} {s['score']:6.2f}")
        for e in s["errors"]:
            print(f"    ! {e}")
        if verbose:
            for i in ROUNDS:
                rd = s["rounds"][i]
                if "ranking" not in rd:
                    continue
                print(f"    r{i}: nDCG {fmt(rd['ndcg@10'])}  recall {fmt(rd['recall@10'])}  "
                      f"excl {fmt(rd['exclusion'])}  pre {fmt(rd['preconditions'])}  "
                      f"app {fmt(rd['applicability'])}  dyn {fmt(rd['dynamics'])}  src {fmt(rd['grounding'])}")
                for m in rd["precondition_misses"]:
                    print(f"        precondition: {m}")
                if rd["wrongly_excluded"]:
                    print(f"        wrongly ruled out: {', '.join(rd['wrongly_excluded'])}")
                if rd["false_alarms_high"]:
                    print(f"        high-confidence findings not in reference: {', '.join(rd['false_alarms_high'])}")
    u = res["usage_total"]
    print(f"{'overall':42} {'':17} {res['overall']:6.2f}")
    print("usage: " + ", ".join(f"{k}={v:g}" for k, v in u.items() if v is not None))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenarios", type=pathlib.Path, default=HERE / "dev_scenarios")
    ap.add_argument("--pred", type=pathlib.Path, action="append", required=True,
                    help="prediction folder; repeat to compare systems (e.g. agent vs baseline)")
    ap.add_argument("--json", type=pathlib.Path, help="write full results to this file")
    ap.add_argument("--only-present", action="store_true",
                    help="score only scenarios that have a prediction folder (default: missing = 0)")
    ap.add_argument("-v", "--verbose", action="store_true", help="per-round metric breakdown")
    args = ap.parse_args(argv)

    validator = try_schema_validator()
    if validator is None:
        print("note: jsonschema not installed; using built-in shape checks only", file=sys.stderr)

    all_res = [evaluate(args.scenarios, p, validator, args.only_present) for p in args.pred]
    for res in all_res:
        print_report(res, args.verbose)
    if args.json:
        args.json.write_text(json.dumps(all_res, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
