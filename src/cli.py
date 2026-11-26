"""Run the dev (or hidden) scenarios end-to-end and write eval-ready reports.

    python -m src.cli --mode baseline --out out/baseline
    python -m src.cli --mode agent     --out out/agent --only S01 S02
    python -m src.cli --mode both      --out out

Protocol (challenge/README.md): round 1 sees profile.json, round 2 adds
observations_1.json, round 3 adds observations_2.json.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from qdrant_client import QdrantClient

from . import config, report
from .assets import recognize
from .baseline import new_ctx, run_round as baseline_round
from .tools import Ctx


def scenario_text(scen_dir: Path) -> tuple[str, list[list[dict]]]:
    prof = json.loads((scen_dir / "profile.json").read_text(encoding="utf-8"))
    text = prof.get("input_text", "")
    for a in prof.get("artifacts", []):
        line = f"[{a.get('type')}]"
        if a.get("port") is not None:
            line += f" port {a['port']}"
        if a.get("value") is not None:
            line += f": {a['value']}"
        text += "\n" + line
    rounds_obs: list[list[dict]] = []
    for i in (1, 2):
        f = scen_dir / f"observations_{i}.json"
        rounds_obs.append(json.loads(f.read_text(encoding="utf-8"))["observations"]
                          if f.exists() else [])
    return text, rounds_obs


def write(out_dir: Path, sid: str, round_no: int, rep: dict) -> None:
    d = out_dir / sid
    d.mkdir(parents=True, exist_ok=True)
    (d / f"round_{round_no}.json").write_text(
        json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")


def run_agent_round(client, runner, ctx: Ctx | None, text: str,
                    obs: list[dict], rnd: int) -> Ctx:
    return runner.run_round(ctx, text, obs, rnd)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="run scenarios -> report JSON")
    ap.add_argument("--scenarios", default="challenge/dev_scenarios")
    ap.add_argument("--out", default="out")
    ap.add_argument("--mode", choices=["agent", "baseline", "both"],
                    default="both")
    ap.add_argument("--only", nargs="*", default=None,
                    help="scenario id prefixes, e.g. S01 S02")
    ap.add_argument("--trace", action="store_true",
                    help="also write out/<mode>/<sid>/trace.json (agent)")
    args = ap.parse_args(argv)

    dev = Path(args.scenarios)
    client = QdrantClient(url=config.QDRANT_URL)
    runner = None
    if args.mode in ("agent", "both"):
        from .agent import AgentRunner
        runner = AgentRunner(client)

    sids = sorted(p.name for p in dev.iterdir()
                  if p.is_dir() and (p / "profile.json").exists())
    if args.only:
        sids = [s for s in sids if any(s.startswith(p) for p in args.only)]

    schema = Path("challenge/report.schema.json")
    for sid in sids:
        text, obs_rounds = scenario_text(dev / sid)
        for mode in (["agent", "baseline"] if args.mode == "both"
                     else [args.mode]):
            t0 = time.time()
            ctx = None
            for rnd in (1, 2, 3):
                # README protocol: R1 = profile only, R2 adds observations_1,
                # R3 adds observations_2
                obs = obs_rounds[rnd - 2] if rnd >= 2 else []
                if mode == "baseline":
                    if rnd == 1:
                        ctx = new_ctx(client, text)
                    baseline_round(ctx, text, obs, rnd)
                else:
                    ctx = runner.run_round(ctx, text, obs, rnd)
                rep = report.build_report(ctx, sid, rnd)
                errs = report.validate(rep, schema)
                out_dir = Path(args.out) / mode
                write(out_dir, sid, rnd, rep)
                if errs:
                    print(f"  !! {mode}/{sid} R{rnd} schema errors: {errs}")
            line = (f"{mode}/{sid}: "
                    f"{len(ctx.state.active)} active, "
                    f"{len(ctx.state.ruled_out)} ruled, "
                    f"{ctx.tool_calls} tool_calls, "
                    f"{ctx.tokens} tok, {time.time() - t0:.0f}s")
            print(line)
            if args.trace and mode == "agent":
                from .agent import AgentRunner
                tr = AgentRunner.trace(ctx)
                (Path(args.out) / mode / sid / "trace.json").write_text(
                    json.dumps(tr, ensure_ascii=False, indent=1),
                    encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
