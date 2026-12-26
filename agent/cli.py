# -*- coding: utf-8 -*-
"""خط فرمان بدون رابط گرافیکی برای اجرای ایجنت روی سناریوهای ارزیابی.

هر سناریو چند دور گفت‌وگو دارد: دور ۱ پروفایل دارایی، و دورهای بعد مشاهدات
(`observations_1.json`, `observations_2.json`, ...). خروجی هر دور یک فایل
`round_N.json` است که با اسکیمای چالش (`challenge/report.schema.json`) معتبر
است و مستقیماً با `challenge/run_eval.py` قابل ارزیابی.

نمونه:
    python -m agent.cli --out out/agent --only S01 S02
    python -m agent.cli --out out/agent --scenarios challenge/dev_scenarios
    python -m agent.cli --out out/final --mode both       # ایجنت + بیس‌لاین بدون LLM
    python -m agent.cli --out out/b --mode baseline        # فقط نسخهٔ ساده (§۵.۴)
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time
import traceback

from . import analyzer, report as report_builder

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEV_SCENARIOS = ROOT / "challenge" / "dev_scenarios"


def scenario_text(scen_dir: pathlib.Path) -> str:
    """متن پیام دور اول: پروفایل دارایی به‌همراه آرتیفکت‌ها (بنرها، هدرها، ...)."""
    profile = json.loads((scen_dir / "profile.json").read_text(encoding="utf-8"))
    text = profile.get("input_text", "")
    for artifact in profile.get("artifacts", []):
        line = f"[{artifact.get('type')}]"
        if artifact.get("port") is not None:
            line += f" port {artifact['port']}"
        if artifact.get("value") is not None:
            line += f": {artifact['value']}"
        text += "\n" + line
    return text


def observation_text(scen_dir: pathlib.Path, batch: int) -> str:
    """متن پیام دورهای بعد: همهٔ متن مشاهدات یک دسته به‌صورت یک پیام."""
    path = scen_dir / f"observations_{batch}.json"
    if not path.exists():
        return ""
    data = json.loads(path.read_text(encoding="utf-8"))
    lines = [str(item.get("text") or "").strip()
             for item in data.get("observations", [])]
    return "\n".join(line for line in lines if line)


def round_messages(scen_dir: pathlib.Path, rounds: int) -> list[tuple[int, str]]:
    """فهرست (شمارهٔ دور، متن پیام) برای یک سناریو."""
    messages: list[tuple[int, str]] = []
    for index in range(rounds):
        if index == 0:
            messages.append((1, scenario_text(scen_dir)))
        else:
            text = observation_text(scen_dir, index)
            if not text.strip():
                break
            messages.append((index + 1, text))
    return messages


def baseline_report(scen_dir: pathlib.Path, round_no: int, rounds: int,
                    prev_ranks: dict[str, int]) -> tuple[dict, dict[str, int], float]:
    """گزارش یک دور از بیس‌لاین قطعی (بدون LLM) مطابق قالب چالش.

    بیس‌لاین شواهد چنددوره‌ای نگه نمی‌دارد؛ در هر دور کل متن تا آن لحظه
    (پروفایل + مشاهدات قبلی) را دوباره با تشخیص قطعی و مقایسهٔ نسخه/بکپورت
    ارزیابی می‌کند. خروجی: (گزارش، رتبه‌های این دور، ثانیه‌ها).
    """
    from . import baseline as baseline_engine

    started = time.time()
    parts = [scenario_text(scen_dir)]
    for index in range(1, round_no):
        text = observation_text(scen_dir, index)
        if text.strip():
            parts.append(text)
    result = baseline_engine.run_baseline("\n".join(parts))
    asset = dict(result.get("asset") or {})
    asset["input_text"] = scenario_text(scen_dir)

    results: list[dict] = []
    hits: list[dict] = []
    ranks: dict[str, int] = {}
    for item in result.get("findings") or []:
        ranks[item["cve"]] = int(item.get("rank") or 0)
        results.append({
            "cve_id": item["cve"],
            "decision": item["decision"],
            "applicability_label": item.get("applicability_label"),
            "applicability_score": item.get("applicability_score"),
            "risk_score": item.get("risk_score"),
            "score": item.get("score"),
            "reason": item.get("why"),
            "impact": "",
            "version_hint": item.get("version_applicability"),
            "basis_source": item.get("basis_source"),
            "conflicts": item.get("source_conflicts") or [],
            "sources": item.get("sources") or [],
        })
        hits.append({"cve_id": item["cve"], "sources": item.get("sources") or []})
    for item in result.get("ruled_out") or []:
        results.append({
            "cve_id": item["cve"],
            "decision": item["decision"],
            "reason": item.get("reason"),
            "ruled_out_reason_key": item.get("reason_key"),
            "version_hint": item.get("version_applicability"),
            "evidence": item.get("evidence") or [],
            "sources": item.get("sources") or [],
        })
        hits.append({"cve_id": item["cve"], "sources": item.get("sources") or []})

    changes: list[dict] = []
    if prev_ranks:
        for cve, old_rank in sorted(prev_ranks.items()):
            new_rank = ranks.get(cve)
            if new_rank is None:
                changes.append({"cve": cve, "from_rank": old_rank,
                                "reason": "در این دور با مقایسهٔ نسخه/بک‌پورت از فهرست یافته‌ها خارج شد"})
            elif new_rank != old_rank:
                changes.append({"cve": cve, "from_rank": old_rank, "to_rank": new_rank,
                                "reason": "رتبه با مقایسهٔ نسخه/بک‌پورت در این دور تغییر کرد"})
        for cve, new_rank in sorted(ranks.items()):
            if cve not in prev_ranks:
                changes.append({"cve": cve, "to_rank": new_rank,
                                "reason": "در این دور با مقایسهٔ نسخه در فهرست یافته‌ها آمد"})

    done = round_no >= rounds or not observation_text(scen_dir, round_no).strip()
    final = {
        "status": "final" if done else "in_progress",
        "stop_reason": ("خط قطعی: مقایسهٔ نسخه و بک‌پورت توزیع برای همهٔ کاندیداها انجام شد؛ "
                        "نسخهٔ بیس‌لاین (بدون LLM) وضعیت شواهد را به‌روزرسانی نمی‌کند.") if done else "",
        "changes": changes,
    }
    report = report_builder.build_report(
        asset, hits, results, final,
        usage={"tool_calls": 1, "seconds": round(time.time() - started, 1)},
        scenario=scen_dir.name, round_no=round_no)
    return report, ranks, time.time() - started


def run_baseline_scenario(scen_dir: pathlib.Path, out_root: pathlib.Path,
                          rounds: int, log: list[str]) -> bool:
    """اجرای نسخهٔ ساده (بدون LLM) روی یک سناریو و نوشتن `round_N.json`ها."""
    sid = scen_dir.name
    started = time.time()
    ok = True
    ranks: dict[str, int] = {}
    for round_no in range(1, len(round_messages(scen_dir, rounds)) + 1):
        try:
            report, ranks, elapsed = baseline_report(scen_dir, round_no, rounds, ranks)
        except Exception as exc:  # noqa: BLE001
            log.append(f"baseline {sid} R{round_no} FAILED: {exc}")
            log.append(traceback.format_exc()[-1500:])
            ok = False
            break
        errors = report_builder.validate_report(report)
        if errors:
            log.append(f"baseline {sid} R{round_no} schema errors: {errors[:5]}")
        target = out_root / sid
        target.mkdir(parents=True, exist_ok=True)
        (target / f"round_{round_no}.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
        log.append(f"baseline {sid} R{round_no}: status={report.get('status')} "
                   f"findings={len(report.get('findings') or [])} "
                   f"ruled={len(report.get('ruled_out') or [])} elapsed={elapsed:.1f}s")
    log.append(f"=== baseline {sid} done ok={ok} total={time.time() - started:.0f}s")
    return ok


def run_scenario(scen_dir: pathlib.Path, out_root: pathlib.Path, rounds: int,
                 log: list[str]) -> bool:
    """اجرای یک سناریو و نوشتن `round_N.json`ها؛ خروجی: موفقیت کامل یا نه."""
    sid = scen_dir.name
    started = time.time()
    session_id = None
    ok = True
    for rnd, message in round_messages(scen_dir, rounds):
        try:
            result = analyzer.analyze_user_message(message, session_id)
        except Exception as exc:  # noqa: BLE001
            log.append(f"{sid} R{rnd} FAILED: {exc}")
            log.append(traceback.format_exc()[-1500:])
            ok = False
            break
        session_id = result.get("session_id") or session_id
        report = result.get("report")
        if not isinstance(report, dict):
            log.append(f"{sid} R{rnd}: no report in final")
            ok = False
            break
        report = dict(report)
        report["scenario"] = sid
        report["round"] = rnd
        errors = report_builder.validate_report(report)
        if errors:
            log.append(f"{sid} R{rnd} schema errors: {errors[:5]}")
        target = out_root / sid
        target.mkdir(parents=True, exist_ok=True)
        (target / f"round_{rnd}.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
        log.append(
            f"{sid} R{rnd}: status={report.get('status')} "
            f"findings={len(report.get('findings') or [])} "
            f"ruled={len(report.get('ruled_out') or [])} "
            f"counts={result.get('counts') or {}} "
            f"elapsed={time.time() - started:.0f}s")
    log.append(f"=== {sid} done ok={ok} total={time.time() - started:.0f}s")
    return ok


def _utf8_stdio() -> None:
    """خروجی استاندارد را UTF-8 می‌کند تا متن فارسی روی کنسول/فایل cp1252 خطا ندهد."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001 - stream بدون reconfigure هم قابل قبول است
            pass


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(
        description="اجرای ایجنت روی سناریوهای ارزیابی و نوشتن گزارش هر دور")
    parser.add_argument("--out", required=True, help="پوشهٔ خروجی (مثلاً out/agent)")
    parser.add_argument("--scenarios", default=str(DEV_SCENARIOS),
                        help="پوشهٔ سناریوها (پیش‌فرض: challenge/dev_scenarios)")
    parser.add_argument("--only", nargs="*", default=None,
                        help="فقط سناریوهایی که شناسه‌شان با این پیشوندها شروع می‌شود")
    parser.add_argument("--rounds", type=int, default=3,
                        help="حداکثر تعداد دورهای گفت‌وگو (پیش‌فرض: ۳)")
    parser.add_argument("--mode", choices=["agent", "baseline", "both"], default="agent",
                        help="agent: ایجنت کامل (پیش‌فرض) · baseline: نسخهٔ ساده بدون LLM · both: هر دو")
    args = parser.parse_args(argv)

    scenarios_dir = pathlib.Path(args.scenarios)
    if not scenarios_dir.is_dir():
        print(f"scenarios folder not found: {scenarios_dir}", flush=True)
        return 2
    out_dir = pathlib.Path(args.out)

    scenario_ids = sorted(path.name for path in scenarios_dir.iterdir()
                          if path.is_dir() and (path / "profile.json").exists())
    if args.only:
        scenario_ids = [sid for sid in scenario_ids
                        if any(sid.startswith(prefix) for prefix in args.only)]

    modes = ["agent", "baseline"] if args.mode == "both" else [args.mode]
    log: list[str] = []
    for sid in scenario_ids:
        ok = True
        for mode in modes:
            out_root = out_dir / mode
            if mode == "baseline":
                ok = run_baseline_scenario(scenarios_dir / sid, out_root,
                                           args.rounds, log) and ok
            else:
                ok = run_scenario(scenarios_dir / sid, out_root,
                                  args.rounds, log) and ok
            print(log[-1], flush=True)
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "agent_run.log").write_text("\n".join(log), encoding="utf-8")
        if not ok:
            print(f"{sid} did not finish cleanly", flush=True)
    print("ALL DONE", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
