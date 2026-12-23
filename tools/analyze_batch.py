"""ابزار analyze_batch: بررسی دسته‌ای CVEها با مدل (تصمیم/پیش‌نیاز/بررسی/تناقض هر CVE)."""
from __future__ import annotations

from collections import Counter

from agent import analyzer, prompts

from . import common


def run(state: dict, tr: common.Trace, batch: list, user_message: str):
    """ابزار بررسی دسته‌ای CVE با مدل (تصمیم/پیش‌نیاز/بررسی/تناقض هر CVE)."""
    ids = [hit.cve_id for hit in batch]
    others = f" و {len(ids) - 1} مورد دیگر" if len(ids) > 1 else ""
    done_n = len(state["decisions"])
    total_n = len(state["hits"])
    progress = {"done": done_n, "total": total_n}
    entry = yield from common.begin_step(
        tr, "analyze_batch", f"بررسی {ids[0]}{others} با مدل",
        detail=(f"CVEهای این دسته: {'، '.join(ids)} | "
                f"پیشرفت: {done_n} از {total_n}"),
        meta={"cves": ids, "done": done_n, "total": total_n},
        state_text=f"در حال بررسی {ids[0]}{others} ({done_n} از {total_n}) …",
        progress=progress, cve=ids,
        call=f"llm.batch_check(cves=[{', '.join(ids)}])")
    prompt = analyzer._build_batch_prompt(
        user_message, state["asset"], batch, state["decisions"],
        state["carry_summary"])
    state["model_calls"] += 1
    error = ""
    result_raw: dict = {}
    try:
        result_raw = yield from analyzer._run_json_stream(
            prompts.batch_check_prompt(), prompt, f"بررسی {ids[0]}{others}")
        decisions = analyzer._normalize_decisions(
            result_raw.get("decisions"), batch, state["asset"])
    except Exception as exc:  # noqa: BLE001 - خطای یک دسته کل تحلیل را متوقف نکند
        error = str(exc)
        yield {"type": "notice", "value": f"خطا در بررسی {ids[0]}{others}: {exc}"}
        decisions = analyzer._normalize_decisions([], batch, state["asset"])
    if not isinstance(result_raw, dict):
        result_raw = {}
    for decision in decisions:
        state["decisions"][decision["cve_id"].upper()] = decision
    state["finalized"] = False
    # CVEهای ارجاع‌شده در توضیحات که مدل درخواست افزودن‌شان را داده است
    queued_refs: list[dict] = []
    queued_extract: list[dict] = []
    if isinstance(result_raw, dict):
        queued_refs.extend(analyzer.queue_add_cves(state, result_raw.get("add_cves")))
        queued_extract.extend(
            analyzer.queue_extract_versions(state, result_raw.get("extract_versions")))
        raw_decisions = result_raw.get("decisions")
        if isinstance(raw_decisions, list):
            for item in raw_decisions:
                if not isinstance(item, dict):
                    continue
                if item.get("add_cves"):
                    queued_refs.extend(analyzer.queue_add_cves(
                        state, item.get("add_cves"),
                        source_cve=str(item.get("cve_id") or "")))
                if item.get("extract_versions"):
                    queued_extract.extend(analyzer.queue_extract_versions(
                        state, item.get("extract_versions")))
    summary = str(result_raw.get("summary") or "").strip()
    if summary:
        state["carry_summary"] = summary
    yield {"type": "decisions", "value": decisions}
    counts = Counter(str(d.get("decision") or "unknown") for d in decisions)
    bits = [f"{key}={counts.get(key, 0)}"
            for key in ("confirmed", "unknown", "ruled_out", "not_related")
            if counts.get(key)]
    result = "تصمیم‌ها: " + ("، ".join(bits) if bits else "ثبت شد")
    if queued_refs:
        result += (" | درخواست افزودن CVE ارجاع‌شده: "
                   + "، ".join(item["cve_id"] for item in queued_refs))
    if queued_extract:
        result += (" | درخواست استخراج بازه نسخه از متن: "
                   + "، ".join(item["cve_id"] for item in queued_extract))
    if error:
        yield from common.end_step(
            tr, entry, status="error",
            result=f"خطای مدل ({error})؛ این دسته نامشخص ثبت شد. {result}",
            meta={"error": error, "decisions": dict(counts)},
            emit_state=False)
    else:
        yield from common.end_step(
            tr, entry, result=result,
            meta={"decisions": dict(counts)}, emit_state=False)
