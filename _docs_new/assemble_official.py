# -*- coding: utf-8 -*-
"""جمع کردن خروجی‌های رسمی agent/baseline در deliverables/official و ساخت run.log.

اجرا:  .\\.venv\\Scripts\\python.exe _docs_new\\assemble_official.py
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TEMP = pathlib.Path(os.environ.get("TEMP") or os.environ.get("TMP") or "/tmp")
PY = ROOT / ".venv" / "Scripts" / "python.exe"
DEST = ROOT / "deliverables" / "official"

SOURCES = {
    "S01_openssh_ubuntu_restart": ("agent", TEMP / "rag_eval_official2" / "agent"),
    "S02_apache_2449_config": ("agent", TEMP / "rag_eval_official" / "agent"),
    "S03_confluence_7102_source_conflict": ("agent", TEMP / "rag_eval_official" / "agent"),
    "S04_jenkins_2441_cli": ("agent", TEMP / "rag_eval_s04_recheck" / "agent"),
    "S05_gitlab_1670_2fa": ("agent", TEMP / "rag_eval_s05_recheck" / "agent"),
    "S06_fortios_sslvpn_unknown_version": ("agent", TEMP / "rag_eval_reset_s06" / "agent"),
    "S07_netscaler_131_4847": ("agent", TEMP / "rag_eval_reset_s07_s10" / "agent"),
    "S08_activemq_5173_exposure": ("agent", TEMP / "rag_eval_reset_s07_s10" / "agent"),
    "S09_teamcity_patch_plugin": ("agent", TEMP / "rag_eval_reset_s07_s10" / "agent"),
    "S10_nginx_118_ubuntu_quiet": ("agent", TEMP / "rag_eval_official2" / "agent"),
}


def copy_rounds(src_root: pathlib.Path, dst_root: pathlib.Path) -> dict:
    usage = {}
    for scenario, (mode, root) in SOURCES.items():
        if mode != "agent":
            continue
        if root.name == "agent":
            pass
        src = root / scenario
        if not src.is_dir():
            print(f"MISSING: {src}")
            continue
        dst = dst_root / scenario
        if dst.exists():
            shutil.rmtree(dst)
        dst.mkdir(parents=True)
        tool_calls = 0
        seconds = 0.0
        for path in sorted(src.glob("round_*.json")):
            shutil.copy2(path, dst / path.name)
            rep = json.loads(path.read_text(encoding="utf-8"))
            u = rep.get("usage") or {}
            tool_calls += int(u.get("tool_calls") or 0)
            seconds += float(u.get("seconds") or 0.0)
        usage[scenario] = {"tool_calls": tool_calls, "seconds": round(seconds, 1)}
    return usage


def copy_baseline(dst_root: pathlib.Path) -> None:
    src_root = TEMP / "rag_eval_baseline" / "baseline"
    for scenario in SOURCES:
        src = src_root / scenario
        if not src.is_dir():
            print(f"MISSING baseline: {src}")
            continue
        dst = dst_root / scenario
        if dst.exists():
            shutil.rmtree(dst)
        dst.mkdir(parents=True)
        for path in sorted(src.glob("round_*.json")):
            shutil.copy2(path, dst / path.name)


def main() -> int:
    agent_dst = DEST / "agent"
    base_dst = DEST / "baseline"
    if agent_dst.exists():
        shutil.rmtree(agent_dst)
    agent_dst.mkdir(parents=True)
    usage = copy_rounds(TEMP, DEST)

    if base_dst.exists():
        shutil.rmtree(base_dst)
    base_dst.mkdir(parents=True)
    copy_baseline(DEST)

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
