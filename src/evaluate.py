"""Scenario -> reports -> run_eval score, independent of the UI.

This is THE endpoint-safe entry point: give it a scenario folder (the four
challenge files) and it runs the full 3-round protocol with the agent,
writes eval-ready round_N.json files and scores them with the official
challenge/run_eval.py.

    # CLI, one custom scenario scored against its expected.json:
    python -m src.evaluate --dir path/to/my_scenario --expected

    # CLI, dev scenarios, agent vs baseline, official table:
    python -m src.evaluate --all --out out

    # HTTP (see src/api.py):
    POST /api/scenario            upload the files (multipart)
    POST /api/scenario/run        {key, mode} -> reports + score
    POST /api/score               {key}       -> score existing reports

Key API:
    run_scenario(key, scen_dir, out_root, mode) -> (reports, out_dir)
    score(out_dir_parent, scen_dir) -> run_eval dict (overall + per round)
"""
from __future__ import annotations

import argparse
import importlib.util
import io
import json
import sys
import time
from contextlib import redirect_stdout
from pathlib import Path

from qdrant_client import QdrantClient

from . import config
from .cli import scenario_text, write


def _load_run_eval():
    p = config.CHALLENGE_DIR / "run_eval.py"
    spec = importlib.util.spec_from_file_location("challenge_run_eval", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)                      # type: ignore[union-attr]
    return mod


def run_scenario(key: str, scen_dir: Path, out_root: Path,
                 mode: str = "agent") -> tuple[list[dict], Path]:
    """Run rounds 1-3 for one scenario dir; write out_root/<key>/round_N.json
    exactly where run_eval expects them. Returns (reports, pred_dir)."""
    client = QdrantClient(url=config.QDRANT_URL)
    text, obs_rounds = scenario_text(scen_dir)
    runner = None
    if mode == "agent":
        from .agent import AgentRunner
        runner = AgentRunner(client)
    out_dir = Path(out_root) / key
    reports: list[dict] = []
    ctx = None
    for rnd in (1, 2, 3):
        obs = obs_rounds[rnd - 2] if rnd >= 2 else []
        if mode == "baseline":
            from .baseline import new_ctx, run_round as baseline_round
            if rnd == 1:
                ctx = new_ctx(client, text)
            baseline_round(ctx, text, obs, rnd)
        else:
            ctx = runner.run_round(ctx, text, obs, rnd)  # type: ignore[union-attr]
        from . import report as _rep
        rep = _rep.build_report(ctx, key, rnd)
        errs = _rep.validate(rep, config.SCHEMA_PATH)
        if errs:
            print(f"  !! {mode}/{key} R{rnd} schema errors: {errs}",
                  file=sys.stderr)
        write(out_root, key, rnd, rep)
        reports.append(rep)
        if mode == "agent":
            # persist the LLM trail every round (tool calls + prose) so any
            # run - CLI, API or script - leaves a full trace next to the report
            from .agent import AgentRunner
            tr = {"round": rnd, "plan": (ctx.messages and str(
                      getattr(ctx.messages[0], "content", ""))[:1500] or ""),
                  "calls": AgentRunner.trace(ctx),
                  "final_text": ctx.last_ai[:2000],
                  "tool_calls": ctx.tool_calls, "tokens": ctx.tokens,
                  "seconds": round(ctx.seconds, 1)}
            tp = out_dir / "trace.json"
            hist = []
            if tp.exists():
                try:
                    hist = json.loads(tp.read_text(encoding="utf-8"))
                except Exception:
                    hist = []
            hist = [h for h in hist if h.get("round") != rnd] + [tr]
            tp.write_text(json.dumps(sorted(hist, key=lambda h: h["round"]),
                                     ensure_ascii=False, indent=1),
                          encoding="utf-8")
    return reports, out_dir


def score(pred_root: Path, scenarios_dir: Path,
          only_present: bool = True) -> dict:
    """Score prediction files with the official run_eval scoring.
    pred_root/<sid>/round_N.json against scenarios_dir/<sid>/expected.json."""
    re_ = _load_run_eval()
    validator = re_.try_schema_validator()
    res = re_.evaluate(Path(scenarios_dir), Path(pred_root), validator,
                       only_present)
    # capture the official human-readable table too
    buf = io.StringIO()
    with redirect_stdout(buf):
        re_.print_report(res, verbose=True)
    res["table"] = buf.getvalue()
    return res


# ---------------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="run scenario(s) end-to-end and score with run_eval")
    ap.add_argument("--dir", help="one scenario folder (profile.json inside)")
    ap.add_argument("--key", help="name to use for the scenario (optional)")
    ap.add_argument("--expected", action="store_true",
                    help="score against this folder's expected.json")
    ap.add_argument("--all", action="store_true",
                    help=f"all dev scenarios in {config.SCENARIOS_DIR}")
    ap.add_argument("--mode", choices=["agent", "baseline", "both"],
                    default="agent")
    ap.add_argument("--out", default="out/quick", help="output root")
    args = ap.parse_args(argv)

    out_root = Path(args.out)
    if args.dir:
        d = Path(args.dir).resolve()
        if not (d / "profile.json").exists():
            print(f"error: {d} has no profile.json", file=sys.stderr)
            return 2
        key = args.key or d.name
        modes = ["agent", "baseline"] if args.mode == "both" else [args.mode]
        sdir = out_root / "_scen" / key
        sdir.mkdir(parents=True, exist_ok=True)
        for f in ("profile.json", "observations_1.json", "observations_2.json",
                  "expected.json"):
            if (d / f).exists():
                (sdir / f).write_bytes((d / f).read_bytes())
        for mode in modes:
            t0 = time.time()
            reps, _ = run_scenario(key, d, out_root / mode, mode)
            print(f"{mode}/{key}: " + " | ".join(
                f"R{r['round']}: {len(r['findings'])} active, "
                f"{len(r['ruled_out'])} ruled" for r in reps) +
                f" ({time.time() - t0:.0f}s)")
            if args.expected and (d / "expected.json").exists():
                res = score(out_root / mode, sdir.parent)
                print(res["table"])
                print(f"OVERALL ({mode}/{key}): {res['overall']:.2f}")
        return 0

    if args.all:
        from .cli import main as cli_main
        cli_main(["--out", str(out_root), "--mode",
                  args.mode if args.mode != "agent" else "agent"])
        preds = [out_root / m for m in
                 (["agent", "baseline"] if args.mode == "both" else [args.mode])]
        res_all = [score(p, config.SCENARIOS_DIR) for p in preds]
        for res in res_all:
            print(res["table"])
            print(f"OVERALL: {res['overall']:.2f}")
        return 0

    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
