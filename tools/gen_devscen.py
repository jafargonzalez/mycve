"""Deliverable §11-4 (dev scenarios): run 2 dev scenarios end-to-end through
the chat API (load -> next -> next) and save every round's schema JSON + the
dialogue + the agent trace.

usage: python tools/_gen_devscen.py [S02 S09]
requires: uvicorn src.api:app on 127.0.0.1:8000 (engine_mode=general)
writes:   deliverables/outputs/DEV_<sid>/{round_N.json, dialogue.md, trace.json}
"""
import io
import json
import pathlib
import sys

import requests

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
BASE = "http://127.0.0.1:8000"
OUT = pathlib.Path("deliverables/outputs")
SC = pathlib.Path("challenge/dev_scenarios")


def run(sid):
    d = OUT / f"DEV_{sid}"
    d.mkdir(parents=True, exist_ok=True)
    sdir = next(p for p in SC.iterdir() if p.name.startswith(sid))
    prof = json.loads((sdir / "profile.json").read_text(encoding="utf-8"))
    user_turns = [prof.get("input_text", "")]
    for i in (1, 2):
        f = sdir / f"observations_{i}.json"
        if f.exists():
            obs = json.loads(f.read_text(encoding="utf-8"))["observations"]
            user_turns.append("\n".join(f"- {o.get('text', o)}"
                                        if isinstance(o, dict) else str(o)
                                        for o in obs))
    print(f"{sid}: load ...", flush=True)
    out = requests.post(BASE + "/api/load",
                        json={"scenario": sdir.name, "mode": "agent"},
                        timeout=600).json()
    sid_full = out["session_id"]
    outs = [out]
    for _ in range(out.get("pending_rounds", 0)):
        print(f"{sid}: next round ...", flush=True)
        outs.append(requests.post(
            BASE + f"/api/session/{sid_full}/next", timeout=600).json())
    trace = requests.get(BASE + f"/api/session/{sid_full}/trace",
                         timeout=60).json()
    (d / "trace.json").write_text(json.dumps(trace, ensure_ascii=False,
                                             indent=1), encoding="utf-8")
    lines = [f"# سناریوی توسعه {sdir.name} — خروجی واقعی چت‌بات (Agent)", "",
             "> از همان UI بارگذاری/«مشاهدات دور بعد» تولید شده "
             "`POST /api/load` + `POST /api/session/{id}/next`؛ "
             "round_N.json همان فایل قابل‌دانلود schema-valid است و "
             "trace.json مسیر ابزارهای ایجنت را نشان می‌دهد.", ""]
    for i, (turn, out) in enumerate(zip(user_turns, outs), start=1):
        rep = out["report"]
        (d / f"round_{i}.json").write_text(
            json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
        errs = out.get("schema_errors") or []
        lines += [f"## کاربر (دور {i})", "", "> "
                  + turn.replace("\n", "\n> "), "",
                  f"## دستیار (دور {i} — status={rep.get('status')}, "
                  f"{len(rep.get('findings', []))} یافته، "
                  f"{len(rep.get('ruled_out', []))} کنارگذاشته، "
                  f"schema_errors={len(errs)})", "",
                  out.get("reply") or "", ""]
        top = rep.get("findings", [])[:3]
        lines.append("**سه رتبه‌ی اول:** " + (" · ".join(
            f"{f['rank']}. {f['cve']} [{f['applicability_label']}, "
            f"risk {f['risk']}]" for f in top) or "—"))
        ch = rep.get("changes", [])
        if ch:
            lines.append("")
            lines.append("**تغییرات:** " + " · ".join(
                f"{c['cve']} {c.get('from_rank')}→{c.get('to_rank')}"
                for c in ch[:6]) + (" ..." if len(ch) > 6 else ""))
        lines += ["", "---", ""]
    (d / "dialogue.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"{sid}: -> {d}")


if __name__ == "__main__":
    for s in (sys.argv[1:] or ["S02", "S09"]):
        run(s)
    print("done.")
