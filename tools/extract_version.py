"""ابزار extract_version: استخراج اعتبارسنجی‌شده بازه نسخه از متن توضیحات CVE.

این ابزار فقط وقتی از طرف مدل درخواست می‌شود اجرا می‌شود که مقایسه قطعی نسخه
(out_of_range/unknown/no_range یا تناقض منابع) پاسخ روشنی نداده و متن توضیحات
صریحاً نسخه(های) آسیب‌پذیر را گفته است. مدل «عین جمله» و بازه‌ها را برمی‌گرداند،
نقل‌قول با متن واقعی رکورد تطبیق داده می‌شود و سپس مقایسه نسخه به‌صورت قطعی
(با `version_hint.compare_extracted_ranges`) انجام و روی تصمیم اعمال می‌شود.
"""
from __future__ import annotations

from agent import analyzer, prompts

from . import common


def _build_extract_prompt(hit, asset: dict, cve_id: str) -> str:
    """ساخت ورودی مدل استخراج بازه: متن کامل توضیحات رکورد و منابعش."""
    sources = analyzer._description_texts(hit)
    lines = [
        f"CVE: {cve_id}",
        f"عنوان: {getattr(hit, 'title', '') or ''}",
        f"نسخه کاربر: {(asset or {}).get('version') or 'نامشخص'}",
        f"محصول شناسایی‌شده: {(asset or {}).get('product') or (asset or {}).get('product_key') or 'نامشخص'}",
        "",
        "متن‌های توضیحات (فقط همین‌ها منبع مجاز نقل‌قول هستند):",
    ]
    for index, (name, text) in enumerate(sources, 1):
        lines.append(f"[منبع {index}] {name}:\n{text}")
    lines.append("")
    lines.append("خروجی JSON را طبق قواعد بده.")
    return "\n".join(lines)


def run(state: dict, tr: common.Trace):
    """CVE بعدی صف استخراج بازه نسخه را با مدل از متن توضیحات می‌خواند و اعتبارسنجی می‌کند."""
    queue = state.setdefault("pending_extract_versions", [])
    if not queue:
        return
    item = queue.pop(0)
    if not isinstance(item, dict):
        return
    cve_id = str(item.get("cve_id") or "").strip().upper()
    reason = " ".join(str(item.get("reason") or "").split())
    if not cve_id:
        return

    entry = yield from common.begin_step(
        tr, "extract_version", f"استخراج بازه نسخه از توضیحات: {cve_id}",
        detail=(f"دلیل درخواست مدل: {reason[:160]}" if reason
                else "حکم مقایسه نسخه قطعی/همسو نبود"),
        meta={"cve": cve_id, "reason": reason[:200]},
        state_text=f"در حال استخراج بازه نسخه از متن {cve_id} …",
        cve=[cve_id],
        call=f'llm.version_extract(cve="{cve_id}")')

    hit = (state.get("hits_by_cve") or {}).get(cve_id)
    if hit is None:
        hit = next((candidate for candidate in (state.get("hits") or [])
                    if str(getattr(candidate, "cve_id", "")).upper() == cve_id), None)
    if hit is None:
        yield from common.end_step(
            tr, entry,
            result=f"{cve_id} در فهرست بررسی نبود؛ استخراج بازه انجام نشد.",
            meta={"extracted": False, "reason": "not_found"},
            emit_state=False)
        return

    if getattr(hit, "extracted_version", None):
        yield from common.end_step(
            tr, entry,
            result=f"بازه {cve_id} قبلاً از متن استخراج و اعتبارسنجی شده بود؛ دوباره اجرا نشد.",
            meta={"extracted": False, "reason": "already_extracted"},
            emit_state=False)
        return

    extracted_list = state.setdefault("extracted_versions", [])
    max_extract = int(state.get("max_extract_versions") or 15)
    if isinstance(extracted_list, list) and len(extracted_list) >= max_extract:
        yield from common.end_step(
            tr, entry,
            result=f"سقف استخراج بازه از متن ({max_extract}) پر شده؛ {cve_id} بررسی نشد.",
            meta={"extracted": False, "reason": "cap_reached"},
            emit_state=False)
        return

    state["model_calls"] = int(state.get("model_calls") or 0) + 1
    raw: dict = {}
    error = ""
    try:
        raw = yield from analyzer._run_json_stream(
            prompts.version_extract_prompt(),
            _build_extract_prompt(hit, state.get("asset") or {}, cve_id),
            f"استخراج بازه نسخه از متن {cve_id}")
    except Exception as exc:  # noqa: BLE001 - خطای استخراج کل تحلیل را متوقف نکند
        error = str(exc)
        yield {"type": "notice",
               "value": f"خطا در استخراج بازه نسخه از متن {cve_id}: {exc}"}

    parsed = (analyzer.parse_extracted_version(hit, state.get("asset") or {}, raw)
              if not error else {"ok": False, "reason": error})
    if not parsed.get("ok"):
        failure_reason = str(parsed.get("reason") or error)
        yield from common.end_step(
            tr, entry,
            status="error" if error else "done",
            result=(
                f"خطای مدل در استخراج بازه {cve_id}: {error}" if error else
                f"استخراج بازه {cve_id} اعتبارسنجی نشد: {failure_reason}؛ تصمیم تغییر نکرد."),
            meta={"extracted": False, "reason": failure_reason,
                  "low_confidence": bool(parsed.get("low_confidence"))},
            emit_state=False)
        return

    applied = analyzer.apply_extracted_version(state, hit, parsed)
    decision = applied.get("decision")
    if isinstance(decision, dict):
        yield {"type": "decisions", "value": [decision]}

    verdict = str(parsed.get("verdict") or "")
    quote = str(parsed.get("quote") or "")
    source = str(parsed.get("source") or "")
    if applied.get("rescued"):
        outcome = (f"{cve_id}: حکم نسخه از «خارج از بازه» به بازه تأییدشده از متن اصلاح شد "
                   "و تصمیم از رد قطعی به نامشخص تغییر کرد.")
    elif applied.get("changed"):
        outcome = f"{cve_id}: تصمیم بر اساس بازه استخراج‌شده از متن به‌روزرسانی شد."
    else:
        outcome = f"{cve_id}: بازه استخراج‌شده با تصمیم فعلی هم‌سو است؛ تغییری لازم نبود."
    yield from common.end_step(
        tr, entry,
        result=(f"{outcome} | حکم: {verdict} | نقل‌قول: «{quote[:140]}»"
                + (f" | منبع نقل‌قول: {source}" if source else "")),
        meta={"extracted": True, "cve": cve_id, "verdict": verdict,
              "source": source, "changed": bool(applied.get("changed")),
              "rescued": bool(applied.get("rescued"))},
        emit_state=False)
