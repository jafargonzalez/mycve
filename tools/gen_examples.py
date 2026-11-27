"""Deliverable §11-4: run the three section-8 EXAMPLES through the CHAT API
exactly like a user would, and save every round's schema JSON + the dialogue.

usage: python tools/_gen_examples.py [EX1 EX2 EX3]
requires: uvicorn src.api:app on 127.0.0.1:8000 (agent mode, engine_mode=general)
writes:   deliverables/outputs/<EX>/round_N.json + dialogue.md
"""
import io
import json
import sys
import pathlib

import requests

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
BASE = "http://127.0.0.1:8000"
OUT = pathlib.Path("deliverables/outputs")

EX = {
    "EX1_backport_openssh": {
        "title": "نمونه ۱ — وصله Backport شده (OpenSSH روی Ubuntu 22.04)",
        "turns": [
            "سرور Ubuntu 22.04، پورت 22 باز است و OpenSSH 8.9p1 اجرا می‌کند.",
            "نسخه‌ی بسته 1:8.9p1-3ubuntu0.10 است.",
        ],
    },
    "EX2_apache_config": {
        "title": "نمونه ۲ — نسخه درست، پیکربندی تعیین‌کننده (Apache 2.4.49)",
        "turns": [
            "پورت 80 باز است. هدر پاسخ:\nServer: Apache/2.4.49 (Unix)",
            "خروجی apachectl -M ماژول cgid_module را نشان می‌دهد.",
            "داخل بلوک <Directory /> عبارت Require all denied وجود دارد.",
        ],
    },
    "EX3_confluence_conflict": {
        "title": "نمونه ۳ — دو منبع با بازه‌ی نسخه‌ی متفاوت (Confluence 7.10.2)",
        "turns": [
            "پورت 8090، صفحه‌ی ورود Confluence. در پاورقی نوشته: Atlassian Confluence 7.10.2",
            "در System Information نسخه 7.10.2 ثبت شده.",
        ],
    },
}


def post(path, body):
    r = requests.post(BASE + path, json=body, timeout=600)
    r.raise_for_status()
    return r.json()


def run(name, spec):
    d = OUT / name
    d.mkdir(parents=True, exist_ok=True)
    lines = [f"# {spec['title']}", "",
             "> تولید شده با همان API چت (`POST /api/chat`)، حالت Agent. "
             "فایل‌های `round_N.json` دقیقاً همان JSON قابل دانلود از چت‌بات "
             "هستند و با `challenge/report.schema.json` اعتبارسنجی می‌شوند.", ""]
    sid = None
    for i, turn in enumerate(spec["turns"], start=1):
        body = {"text": turn, "mode": "agent"} if sid is None \
            else {"session_id": sid, "text": turn}
        print(f"{name} round {i} ...", flush=True)
        out = post("/api/chat", body)
        sid = out["session_id"]
        rep = out["report"]
        (d / f"round_{i}.json").write_text(
            json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
        errs = out.get("schema_errors") or []
        lines += [f"## کاربر (دور {i})", "", "> " + turn.replace("\n", "  "), "",
                  f"## دستیار (دور {i} — status={rep.get('status')}, "
                  f"{len(rep.get('findings', []))} یافته، "
                  f"{len(rep.get('ruled_out', []))} کنارگذاشته، "
                  f"schema_errors={len(errs)})", "",
                  out.get("reply") or "(خلاصه‌ای ثبت نشد)", "", "---", ""]
        top = rep.get("findings", [])[:3]
        lines.append("**سه رتبه‌ی اول:** " + (" · ".join(
            f"{f['rank']}. {f['cve']} [{f['applicability_label']}, risk {f['risk']}]"
            for f in top) or "—"))
        ro = rep.get("ruled_out", [])
        if ro:
            lines.append("")
            lines.append("**کنارگذاشته‌شده‌ها:** " + " · ".join(
                f"{r['cve']} ({r.get('reason_key', r.get('reason', '')[:40])})"
                for r in ro[:6]) + (" ..." if len(ro) > 6 else ""))
        lines.append("")
    (d / "dialogue.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"{name}: -> {d}")


if __name__ == "__main__":
    keys = sys.argv[1:] or list(EX)
    for k in keys:
        run(k, EX[k])
    print("done.")
