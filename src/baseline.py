"""No-LLM baseline: the same deterministic pipeline without the ReAct step.

asset recognition -> kbmatch candidates -> observation engine -> report.
Used as the comparison floor in run_eval (agent vs baseline).
"""
from __future__ import annotations

from .assets import recognize
from .tools import Ctx


def new_ctx(client, profile_text: str) -> Ctx:
    ctx = Ctx(client, recognize(profile_text), profile_text)
    ctx.seed_candidates()
    return ctx


def run_round(ctx: Ctx, profile_text: str, observations: list[dict],
              round_no: int) -> Ctx:
    ctx.round_no = round_no
    ctx.prev_ranks = {f.cve: f.rank for f in ctx.state.active.values()}
    ctx.final, ctx.stop_reason = False, ""
    ctx.start_round(observations)
    ctx.recompute()
    if round_no >= 3:
        ctx.final = True
        ctx.stop_reason = ("baseline: all three rounds processed; version, "
                           "backport and precondition state are fully settled "
                           "by the deterministic pipeline")
    return ctx
