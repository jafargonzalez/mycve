# -*- coding: utf-8 -*-
"""بازتولید deliverables/outputs با کد فعلی (سه نمونهٔ بند ۸ + دو سناریوی توسعه).

اجرا:  .\\.venv\\Scripts\\python.exe _docs_new\\gen_outputs.py
"""
from __future__ import annotations

import json
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent import analyzer, report as report_builder  # noqa: E402

OUT = ROOT / "deliverables" / "outputs_new"


def scenario_text(scen_dir: pathlib.Path) -> str:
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
    path = scen_dir / f"observations_{batch}.json"
    if not path.exists():
        return ""
    data = json.loads(path.read_text(encoding="utf-8"))
    return "\n".join(str(item.get("text") or "").strip()
                     for item in data.get("observations", []) if str(item.get("text") or "").strip())


CASES = [
    ("EX1_backport_openssh", [
        "سرور Ubuntu 22.04، پورت ۲۲ باز است و OpenSSH 8.9p1 اجرا می‌کند.",
        "نسخه‌ی بسته 1:8.9p1-3ubuntu0.10 است.",
    ]),
    ("EX2_apache_config", [
        "پورت ۸۰، هدر پاسخ: Server: Apache/2.4.49 (Unix)",
        "چرا ماژول CGI مهم است؟",
        "داخل <Directory /> عبارت Require all denied هست. ماژول cgid هم بارگذاری شده.",
    ]),
    ("EX3_confluence_conflict", [
        "پورت ۸۰۹۰، صفحه‌ی ورود Confluence. در پاورقی نوشته: Atlassian Confluence 7.10.2",
        "در System Information نسخه 7.10.2 ثبت شده.",
    ]),
]

DEV_CASES = {
    "DEV_S02": ROOT / "challenge" / "dev_scenarios" / "S02_apache_2449_config",
    "DEV_S09": ROOT / "challenge" / "dev_scenarios" / "S09_teamcity_patch_plugin",
}


def run_case(name: str, messages: list[str], scenario: str) -> None:
    target = OUT / name
    target.mkdir(parents=True, exist_ok=True)
    session_id = None
    dialogue = [f"# {name} — output of the current agent (rounds in order)", ""]
    for index, message in enumerate(messages, start=1):
        started = time.time()
        result = analyzer.analyze_user_message(message, session_id)
        session_id = result.get("session_id") or session_id
        rep = dict(result.get("report") or {})
        rep["scenario"] = scenario
        rep["round"] = index
        errors = report_builder.validate_report(rep)
        (target / f"round_{index}.json").write_text(
            json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
        dialogue.append(f"## Round {index} ({time.time() - started:.0f}s, "
                        f"status={rep.get('status')}, schema_errors={len(errors)})")
        dialogue.append("### User")
        dialogue.append(message)
        dialogue.append("### Assistant")
        dialogue.append(str(result.get("answer") or "").strip() or "(no answer)")
        dialogue.append("")
        print(f"{name} R{index}: status={rep.get('status')} "
              f"findings={len(rep.get('findings') or [])} "
              f"ruled={len(rep.get('ruled_out') or [])} "
              f"schema_errors={errors[:2]}", flush=True)
    (target / "dialogue.md").write_text("\n".join(dialogue), encoding="utf-8")


def main() -> int:
    for name, messages in CASES:
        run_case(name, messages, name)
    for name, scen_dir in DEV_CASES.items():
        messages = [scenario_text(scen_dir)]
        for batch in (1, 2):
            text = observation_text(scen_dir, batch)
            if text.strip():
                messages.append(text)
        run_case(name, messages, scen_dir.name)
    print("ALL DONE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
