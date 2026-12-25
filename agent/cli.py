# -*- coding: utf-8 -*-
"""خط فرمان بدون رابط گرافیکی برای اجرای ایجنت روی سناریوهای ارزیابی.

هر سناریو چند دور گفت‌وگو دارد: دور ۱ پروفایل دارایی، و دورهای بعد مشاهدات
(`observations_1.json`, `observations_2.json`, ...). خروجی هر دور یک فایل
`round_N.json` است که با اسکیمای چالش (`challenge/report.schema.json`) معتبر
است و مستقیماً با `challenge/run_eval.py` قابل ارزیابی.

نمونه:
    python -m agent.cli --out out/agent --only S01 S02
    python -m agent.cli --out out/agent --scenarios challenge/dev_scenarios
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
    args = parser.parse_args(argv)

    scenarios_dir = pathlib.Path(args.scenarios)
    if not scenarios_dir.is_dir():
        print(f"scenarios folder not found: {scenarios_dir}", flush=True)
        return 2
    out_dir = pathlib.Path(args.out)
    out_root = out_dir / "agent"

    scenario_ids = sorted(path.name for path in scenarios_dir.iterdir()
                          if path.is_dir() and (path / "profile.json").exists())
    if args.only:
        scenario_ids = [sid for sid in scenario_ids
                        if any(sid.startswith(prefix) for prefix in args.only)]

    log: list[str] = []
    for sid in scenario_ids:
        ok = run_scenario(scenarios_dir / sid, out_root, args.rounds, log)
        print(log[-1], flush=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "agent_run.log").write_text("\n".join(log), encoding="utf-8")
        if not ok:
            print(f"{sid} did not finish cleanly", flush=True)
    print("ALL DONE", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
