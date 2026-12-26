# -*- coding: utf-8 -*-
"""جمع کردن خروجی‌های رسمی agent/baseline در deliverables/official + run.log.

اجرا:  .\\.venv\\Scripts\\python.exe _docs_new\\assemble_official.py
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
TEMP = pathlib.Path(os.environ.get("TEMP") or os.environ.get("TMP") or "/tmp")
PY = ROOT / ".venv" / "Scripts" / "python.exe"
DEST = ROOT / "deliverables" / "official"

# منبع هر سناریو: پوشهٔ ران نهایی (agent) در TEMP
AGENT_RUNS = {
    "S01_openssh_ubuntu_restart": "rag_eval_official2/agent",
    "S02_apache_2449_config": "rag_eval_official/agent",
    "S03_confluence_7102_source_conflict": "rag_eval_official/agent",
    "S04_jenkins_2441_cli": "rag_eval_s04_recheck/agent",
    "S05_gitlab_1670_2fa": "rag_eval_s05_recheck/agent",
    "S06_fortios_sslvpn_unknown_version": "rag_eval_reset_s06/agent",
    "S07_netscaler_131_4847": "rag_eval_reset_s07_s10/agent",
    "S08_activemq_5173_exposure": "rag_eval_reset_s07_s10/agent",
    "S09_teamcity_patch_plugin": "rag_eval_reset_s07_s10/agent",
    "S10_nginx_118_ubuntu_quiet": "rag_eval_official2/agent",
}

BASELINE_RUN = "rag_eval_baseline2/baseline"


def main() -> int:
    agent_dst = DEST / "agent"
    base_dst = DEST / "baseline"
    for folder in (agent_dst, base_dst):
        if folder.exists():
            shutil.rmtree(folder)
        folder.mkdir(parents=True)

    usage = {}
    missing = []
    for sid, rel in AGENT_RUNS.items():
        src = TEMP / rel / sid
        if not src.is_dir():
            missing.append(str(src))
            continue
        dst = agent_dst / sid
        dst.mkdir(parents=True)
        tool_calls, seconds = 0, 0.0
        for path in sorted(src.glob("round_*.json")):
            shutil.copy2(path, dst / path.name)
            rep = json.loads(path.read_text(encoding="utf-8"))
            u = rep.get("usage") or {}
            tool_calls += int(u.get("tool_calls") or 0)
            seconds += float(u.get("seconds") or 0.0)
        usage[sid] = {"tool_calls": tool_calls, "seconds": round(seconds, 1)}

    for sid in AGENT_RUNS:
        src = TEMP / BASELINE_RUN / sid
        if not src.is_dir():
            missing.append(str(src))
            continue
        dst = base_dst / sid
        dst.mkdir(parents=True)
        for path in sorted(src.glob("round_*.json")):
            shutil.copy2(path, dst / path.name)

    if missing:
        print("MISSING:", *missing, sep="\n  ")

    (ROOT / "data" / "official_usage.json").write_text(
        json.dumps(usage, ensure_ascii=False, indent=1), encoding="utf-8")

    log = ["# Official run — agent and baseline on challenge/dev_scenarios", ""]
    for label, pred in (("agent", agent_dst), ("baseline", base_dst)):
        cmd = [str(PY), str(ROOT / "challenge" / "run_eval.py"),
               "--scenarios", str(ROOT / "challenge" / "dev_scenarios"),
               "--pred", str(pred), "-v"]
        out = subprocess.run(cmd, capture_output=True, text=True,
                             encoding="utf-8", errors="replace", cwd=str(ROOT))
        log.append(f"## run_eval.py --pred {label}")
        log.append(out.stdout.strip())
        log.append("")
        print(f"--- {label} ---")
        print(out.stdout)
    (DEST / "run.log").write_text("\n".join(log), encoding="utf-8")
    print("usage:", json.dumps(usage, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
