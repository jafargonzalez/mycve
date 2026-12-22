"""حلقه ایجنت داده‌محور: توالی ابزارها، تصمیم‌گیری بر اساس وضعیت و پایان صریح.

به‌جای یک خط لوله ثابت، در هر گام وضعیت فعلی (دارایی تشخیص‌داده‌شده، کاندیدهای
بررسی‌نشده، تناقض‌های بررسی‌نشده، نسبت موارد ردشده/نامشخص و ...) خوانده می‌شود
و قدم بعدی انتخاب می‌شود:

    baseline -> extract_asset -> kb_search -> analyze_batch(ها)
      -> investigate_conflicts(ها) -> finalize
      -> [تصمیم: کوئری تکمیلی یا جمع‌بندی] -> synthesize -> report -> تمام شد

هر ابزار در رویداد `trace` (توالی کارها) و «کار جاری» در رویداد `state` به UI
منتقل می‌شود. وقتی همه CVEها بررسی شدند، رویداد `state` با kind=done و یک
ردیف پایانی در `trace` با متن «تمام شد ...» منتشر می‌شود.
"""
from __future__ import annotations

import re
import time
import uuid
from collections import Counter
from typing import Generator

from . import analyzer, baseline, config, prompts, query_builder, report, search, session

CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# برچسب فارسی ابزارها (برای نمایش کنار نام فنی ابزار در بخش زرد توالی کارها)
TOOL_LABELS = {
    "baseline": "بیس‌لاین قطعی",
    "extract_asset": "تحلیل ورودی",
    "kb_search": "جستجوی پایگاه دانش",
    "analyze_batch": "بررسی CVE با مدل",
    "investigate_conflicts": "بررسی تناقض منابع",
    "finalize": "امتیازدهی و رتبه‌بندی",
    "plan": "تصمیم‌گیری",
    "synthesize": "جمع‌بندی پاسخ",
    "report": "ساخت گزارش",
    "observe": "تحلیل مشاهده جدید",
    "finish": "پایان",
}

_FIELD_LABELS = {
    "cvss": "CVSS",
    "severity": "شدت",
    "cwe": "CWE",
    "version_range": "بازه نسخه",
    "other": "سایر",
}

_MAX_STEPS = 200


def _clock() -> str:
    """ساعت جاری برای مهر زمانی مراحل توالی."""
    return time.strftime("%H:%M:%S")


# ------------------------------------------------------------- ثبت توالی کارها
class Trace:
    """ثبت توالی کارهای ایجنت (ابزارها و تصمیم‌ها) برای نمایش زنده و خروجی نهایی."""

    def __init__(self) -> None:
        self.entries: list[dict] = []
        self.tools_used: list[str] = []
        self.seq = 0
        self.state_text = ""

    def begin(self, tool: str, title: str, detail: str = "", *, kind: str = "tool",
              meta: dict | None = None, state_text: str = "",
              call: str = "") -> dict:
        self.seq += 1
        entry = {
            "id": f"t{self.seq}",
            "seq": self.seq,
            "kind": kind,
            "tool": tool,
            "tool_label": TOOL_LABELS.get(tool, tool),
            "title": title,
            "detail": detail or "",
            "call": call or "",
            "status": "running",
            "started_at": _clock(),
        }
        if meta:
            entry["meta"] = dict(meta)
        self.entries.append(entry)
        if kind == "tool" and tool not in self.tools_used:
            self.tools_used.append(tool)
        self.state_text = state_text or title
        return entry

    def end(self, entry: dict, *, result: str = "", status: str = "done",
            meta: dict | None = None, title: str | None = None,
            state_text: str | None = None) -> dict:
        entry["status"] = status
        entry["result"] = result or ""
        entry["finished_at"] = _clock()
        if title:
            entry["title"] = title
        if meta:
            entry["meta"] = {**(entry.get("meta") or {}), **meta}
        if state_text is not None:
            self.state_text = state_text
        return entry


def _trace_event(entry: dict) -> dict:
    """رویداد SSE یک ردیف توالی (نسخه کپی برای جلوگیری از تغییر پس از ارسال)."""
    return {"type": "trace", "value": dict(entry)}


def _state_event(text: str, *, kind: str = "info", tool: str | None = None,
                 progress: dict | None = None,
                 cve: list[str] | None = None,
                 tools: list[str] | None = None) -> dict:
    """رویداد «وضعیت کنونی ایجنت» برای نمایش کار جاری."""
    value: dict = {"text": text, "kind": kind}
    if tool:
        value["tool"] = tool
    if progress is not None:
        value["progress"] = progress
    if cve:
        value["cve"] = cve
    if tools:
        value["tools"] = list(tools)
    return {"type": "state", "value": value}


def _begin_step(tr: Trace, tool: str, title: str, detail: str = "", *,
                kind: str = "tool", meta: dict | None = None,
                state_text: str = "", progress: dict | None = None,
                cve: list[str] | None = None, call: str = ""):
    """شروع یک گام: ثبت و ارسال رویداد trace + state؛ دیکشنری گام را return می‌کند."""
    entry = tr.begin(tool, title, detail, kind=kind, meta=meta,
                     state_text=state_text or title, call=call)
    yield _trace_event(entry)
    yield _state_event(state_text or title,
                       kind="tool" if kind == "tool" else kind,
                       tool=tool, progress=progress, cve=cve)
    return entry


def _end_step(tr: Trace, entry: dict, *, result: str = "", status: str = "done",
              meta: dict | None = None, title: str | None = None,
              state_text: str | None = None, progress: dict | None = None,
              cve: list[str] | None = None, emit_state: bool = True):
    """پایان یک گام: به‌روزرسانی رویداد trace و (در صورت نیاز) state."""
    tr.end(entry, result=result, status=status, meta=meta, title=title,
           state_text=state_text)
    yield _trace_event(entry)
    if emit_state:
        text = state_text or (
            f"{entry.get('tool_label')}: {result}" if result else entry.get("title") or "")
        yield _state_event(text,
                           kind="tool" if status == "done" else "error",
                           tool=entry.get("tool"), progress=progress, cve=cve)


# --------------------------------------------------------------- وضعیت و تصمیم
def _new_state(session_id: str, round_no: int) -> dict:
    """ساخت وضعیت اولیه اجرای ایجنت."""
    return {
        "mode": "initial",
        "started_at": time.time(),
        "model_calls": 0,
        "steps": 0,
        "session_id": session_id,
        "round_no": round_no,
        "baseline_done": False,
        "baseline": {},
        "asset": {},
        "search_done": False,
        "hits": [],
        "hits_by_cve": {},
        "decisions": {},
        "carry_summary": "",
        "queries_run": [],
        "requery_attempts": 0,
        "max_requery": 1,
        "conflicts_reviewed": set(),
        "conflict_reviews": [],
        "finalized": False,
        "synthesized": False,
        "changes": [],
        "old_ranks": {},
    }


def _unanalysed_hits(state: dict) -> list:
    """کاندیدهای پیدا شده که هنوز تصمیم ندارند."""
    decisions = state.get("decisions") or {}
    return [hit for hit in (state.get("hits") or [])
            if hit.cve_id.upper() not in decisions]


def _pending_conflicts(state: dict) -> list[str]:
    """CVEهایی که تناقض منابع دارند ولی هنوز بررسی نشده‌اند."""
    reviewed = state.get("conflicts_reviewed") or set()
    out: list[str] = []
    for cve_id, decision in (state.get("decisions") or {}).items():
        if (decision.get("conflicts") or []) and cve_id not in reviewed:
            out.append(cve_id)
    return out


def _decide_next(state: dict) -> str:
    """تصمیم داده‌محور درباره قدم بعدی بر اساس وضعیت فعلی اجرا."""
    if not state.get("baseline_done"):
        return "baseline"
    if not state.get("asset"):
        return "extract_asset"
    if not state.get("search_done"):
        return "kb_search"
    if _unanalysed_hits(state):
        return "analyze_batch"
    if _pending_conflicts(state):
        return "investigate_conflicts"
    if not state.get("finalized"):
        return "finalize"
    return "plan"


def _expansion_queries(state: dict, user_message: str) -> list[str]:
    """کوئری‌های جایگزین/گسترده‌تر که هنوز اجرا نشده‌اند."""
    asset = state.get("asset") or {}
    product = str(asset.get("product") or "").strip()
    version = str(asset.get("version") or "").strip()
    keywords = [str(k).strip() for k in (asset.get("keywords") or []) if str(k).strip()]
    candidates: list[str] = []
    if product and version:
        candidates.append(f"{product} {version} vulnerability")
    product_lower = product.lower()
    useful_keywords = [
        keyword for keyword in keywords
        if keyword.lower() not in product_lower and keyword.lower() != product_lower
    ]
    if product and useful_keywords:
        candidates.append(f"{product} {' '.join(useful_keywords[:4])}")
    if product:
        candidates.append(f"{product} security advisory CVE")
        candidates.append(product)
    if not product:
        words = re.findall(r"[A-Za-z][A-Za-z0-9._-]{2,}", user_message or "")
        if words:
            candidates.append(" ".join(words[:5]))
    seen = {q.strip().lower() for q in (state.get("queries_run") or [])}
    result: list[str] = []
    for query in candidates:
        normalized = " ".join(query.split())
        if normalized and normalized.lower() not in seen and normalized not in result:
            result.append(normalized)
    return result


def _decide_after_finalize(state: dict,
                           user_message: str) -> tuple[str, str, str]:
    """بعد از امتیازدهی: آیا کوئری تکمیلی لازم است یا جمع‌بندی کافی است؟

    خروجی: (action, reason, query)؛ action یکی از "requery" یا "synthesize".
    """
    decisions = state.get("decisions") or {}
    total = len(decisions)
    counts = Counter(str(d.get("decision") or "unknown") for d in decisions.values())
    ruled = counts.get("ruled_out", 0) + counts.get("not_related", 0)
    open_n = counts.get("confirmed", 0) + counts.get("unknown", 0)
    hits_n = len(state.get("hits") or [])
    requery_used = int(state.get("requery_attempts") or 0)
    max_requery = int(state.get("max_requery") or 0)
    candidates = _expansion_queries(state, user_message)

    if requery_used >= max_requery:
        summary = (f"{total} مورد بررسی شد "
                   f"({counts.get('confirmed', 0)} تأییدشده، "
                   f"{counts.get('unknown', 0)} نامشخص، {ruled} رد/نامرتبط)")
        if max_requery == 0:
            return ("synthesize",
                    f"دور بازبینی است و کوئری جدید لازم نیست؛ {summary}؛ به جمع‌بندی می‌روم.",
                    "")
        return ("synthesize",
                f"سقف کوئری تکمیلی ({max_requery}) استفاده شده؛ {summary}؛ به جمع‌بندی می‌روم.",
                "")

    if total == 0:
        if candidates:
            return ("requery",
                    "هیچ CVEای پیدا نشد؛ با یک کوئری گسترده‌تر دوباره جستجو می‌کنم تا "
                    "کاندیدهای جدید اضافه شوند.",
                    candidates[0])
        return ("synthesize",
                "هیچ CVEای پیدا نشد و کوئری جایگزینی هم ندارم؛ مستقیم به جمع‌بندی می‌روم.",
                "")

    if hits_n < 3 and candidates:
        return ("requery",
                f"فقط {hits_n} کاندید پیدا شد؛ برای اطمینان یک کوئری گسترده‌تر می‌زنم تا "
                "CVEهای بیشتری بررسی شوند.",
                candidates[0])

    if total >= 4 and ruled / total >= 0.7 and open_n <= 1 and candidates:
        return ("requery",
                f"{ruled} از {total} مورد ({round(100 * ruled / total)}٪) رد شده‌اند و فقط "
                f"{open_n} مورد باز است؛ یک کوئری گسترده‌تر می‌زنم تا کاندیدهای جدیدی "
                "اضافه شوند و شاید CVE واقعی جا افتاده باشد.",
                candidates[0])

    if total >= 4 and open_n / total >= 0.8 and hits_n < 10 and candidates:
        return ("requery",
                f"{open_n} از {total} مورد باز/نامشخص مانده و کاندیدها کم است ({hits_n})؛ "
                "کوئری گسترده‌تری برای یافتن شواهد بیشتر می‌زنم.",
                candidates[0])

    return ("synthesize",
            f"همه {total} مورد بررسی شدند ({counts.get('confirmed', 0)} تأییدشده، "
            f"{counts.get('unknown', 0)} نامشخص، {ruled} رد/نامرتبط) و بودجه کوئری "
            "تکمیلی هم لازم نیست؛ به جمع‌بندی نهایی می‌روم.",
            "")


# -------------------------------------------------------------- بررسی تناقض‌ها
def _conflict_field(item: dict) -> str:
    """دسته یک تناقض (cvss/severity/cwe/version_range/other)."""
    field = str(item.get("field") or "").strip().lower()
    if field:
        return field
    category = analyzer._conflict_category(item)
    return category if category in _FIELD_LABELS else "other"


def _review_conflicts(cve_id: str, decision: dict, hit) -> dict:
    """بررسی یکتای تناقض‌های منابع یک CVE و ساخت نتیجه بررسی (مبنای تحلیل)."""
    conflicts = [item for item in (decision.get("conflicts") or [])
                 if isinstance(item, dict)]
    basis = str(decision.get("basis_source")
                or getattr(hit, "basis_source", "") or "").strip()
    basis_authority = None
    sources_info = getattr(hit, "sources", None) or []
    for entry in sources_info:
        if str(entry.get("source") or "").strip() == basis:
            basis_authority = entry.get("authority")
            break
    fields: list[str] = []
    sources: list[str] = []
    notes: list[str] = []
    for item in conflicts:
        field = _conflict_field(item)
        if field not in fields:
            fields.append(field)
        for name in (item.get("between") or []):
            name = str(name).strip()
            if name and name not in sources:
                sources.append(name)
        values = item.get("values") if isinstance(item.get("values"), dict) else {}
        chosen = values.get(basis) if basis else None
        between = "، ".join(str(name) for name in (item.get("between") or []))
        label = _FIELD_LABELS.get(field, field)
        if field == "cvss" and chosen is not None:
            note = f"{label} مبنا {chosen} از {basis} است؛ اختلاف بین {between} ثبت شد."
        elif field == "severity" and chosen is not None:
            note = f"{label} مبنا «{chosen}» از {basis} است؛ اختلاف بین {between} ثبت شد."
        elif field == "version_range":
            note = (f"{label}: ارزیابی قطعی روی اجتماع بازه‌های همه منابع و با اولویت "
                    f"منبع مبنا ({basis or 'نامشخص'}) انجام شد؛ نظر منابع بین {between} "
                    "متفاوت بود.")
        elif field == "cwe" and chosen is not None:
            note = (f"{label} مبنا «{chosen}» از {basis} است؛ اجتماع CWEها فقط "
                    "اطلاعات تکمیلی است.")
        else:
            explanation = str(item.get("explanation") or "").strip()
            note = f"{label}: {explanation or ('اختلاف بین ' + between)}"
        notes.append(note)
    return {
        "cve": cve_id,
        "basis_source": basis,
        "basis_authority": basis_authority,
        "fields": fields,
        "field_labels": [_FIELD_LABELS.get(field, field) for field in fields],
        "sources": sources,
        "count": len(conflicts),
        "summary": " ".join(notes)[:900],
        "conflicts": [{
            "about": str(item.get("about") or "").strip(),
            "between": [str(name) for name in (item.get("between") or [])],
            "field": _conflict_field(item),
            "explanation": str(item.get("explanation") or "").strip(),
        } for item in conflicts],
    }


# --------------------------------------------------------- گام‌های ابزار (tools)
def _baseline_step(state: dict, tr: Trace, user_message: str):
    """ابزار بیس‌لاین قطعی (بدون مدل) برای نمایش/گزارش کمکی."""
    yield {"type": "status", "value": "مقایسه قطعی نسخه..."}
    entry = yield from _begin_step(
        tr, "baseline", "مقایسه قطعی نسخه (بدون مدل)",
        detail="تشخیص دارایی و مقایسه بازه‌ها از روی رکوردهای پایگاه دانش",
        state_text="در حال مقایسه قطعی نسخه…",
        call="baseline.run_baseline(user_message)")
    baseline_result = baseline.run_baseline(user_message)
    state["baseline"] = baseline_result
    state["baseline_done"] = True
    yield {"type": "baseline", "value": baseline_result}
    counts = baseline_result.get("counts") or {}
    detected = baseline_result.get("asset") or {}
    yield from _end_step(
        tr, entry,
        result=(f"دارایی تشخیصی: {detected.get('product') or 'نامشخص'} "
                f"{detected.get('version') or ''} | "
                f"تأییدشده {counts.get('confirmed', 0)}، "
                f"نامشخص {counts.get('unknown', 0)}، "
                f"ردشده {counts.get('ruled_out', 0)}، "
                f"نامرتبط {counts.get('not_related', 0)}"),
        meta={"counts": counts},
        emit_state=False)


def _extract_asset_step(state: dict, tr: Trace, user_message: str):
    """ابزار تحلیل ورودی: تشخیص محصول/نسخه با مدل + تکمیل از تشخیص قطعی."""
    yield {"type": "status", "value": "تحلیل اولیه ورودی..."}
    entry = yield from _begin_step(
        tr, "extract_asset", "تحلیل ورودی و تشخیص محصول/نسخه",
        detail=f"متن کاربر: {user_message[:200]}",
        state_text="در حال تحلیل ورودی و تشخیص دارایی…",
        call="llm.extract_asset(user_message)")
    state["model_calls"] += 1
    error = ""
    asset_raw: dict = {}
    try:
        asset_raw = yield from analyzer._run_json_stream(
            prompts.extraction_prompt(), user_message, "تحلیل اولیه ورودی", 4000)
    except Exception as exc:  # noqa: BLE001 - خطای مدل مانع ادامه نیست
        error = str(exc)
    if not isinstance(asset_raw, dict):
        asset_raw = {}
    asset = query_builder.normalize_asset(asset_raw, user_message)
    detected = (state.get("baseline") or {}).get("asset") or {}
    if not asset.get("product") and detected.get("product"):
        asset["product"] = detected["product"]
        asset["confidence"] = asset.get("confidence") or detected.get("confidence") or 0.4
    if not asset.get("version") and detected.get("version"):
        asset["version"] = detected["version"]
    if not asset.get("distro") and detected.get("distro"):
        asset["distro"] = detected["distro"]
    if not asset.get("search_query"):
        parts = [asset.get("product"), asset.get("version"),
                 *(asset.get("keywords") or [])]
        asset["search_query"] = " ".join(str(p) for p in parts if p) or user_message
    state["asset"] = asset
    yield {"type": "asset", "value": asset}
    if error:
        yield from _end_step(
            tr, entry, status="error",
            result=f"خطای مدل: {error}؛ از تشخیص قطعی/متن خام استفاده شد",
            meta={"error": error}, emit_state=False)
        return
    yield from _end_step(
        tr, entry,
        result=(f"محصول: {asset.get('product') or 'نامشخص'} | "
                f"نسخه: {asset.get('version') or 'نامشخص'} | "
                f"توزیع: {asset.get('distro') or 'نامشخص'} | "
                f"کوئری: {asset.get('search_query') or '—'}"),
        meta={"search_query": asset.get("search_query")},
        emit_state=False)


def _kb_search_step(state: dict, tr: Trace, query: str, *, reason: str,
                    initial: bool = False):
    """ابزار جستجوی هیبریدی: کوئری می‌زند و کاندیدها را (بدون تکرار) اضافه می‌کند."""
    progress = {"done": len(state["decisions"]), "total": len(state["hits"])}
    entry = yield from _begin_step(
        tr, "kb_search", f"کوئری زدن در پایگاه دانش: {query}",
        detail=f"جستجوی هیبریدی (dense + sparse) | دلیل: {reason}",
        meta={"query": query, "reason": reason},
        state_text=f"در حال کوئری زدن: {query} …", progress=progress,
        call=f'search.search_cves(query="{query}", limit={config.SEARCH_LIMIT})')
    yield {"type": "status", "value": f"جستجوی هیبریدی در پایگاه دانش: {query}"}
    error = ""
    try:
        found = analyzer._unique_hits(search.search_cves(query, asset=state["asset"]))
    except Exception as exc:  # noqa: BLE001 - خطای جستجو مانع ادامه نیست
        found = []
        error = str(exc)
    existing_ids = {hit.cve_id.upper() for hit in state["hits"]}
    added = [hit for hit in found if hit.cve_id.upper() not in existing_ids]
    if initial:
        state["hits"] = list(found)
        state["hits_by_cve"] = {hit.cve_id.upper(): hit for hit in state["hits"]}
        yield {"type": "hits", "value": [analyzer._hit_as_dict(hit)
                                         for hit in state["hits"]]}
    else:
        state["hits"].extend(added)
        state["hits_by_cve"] = {hit.cve_id.upper(): hit for hit in state["hits"]}
        if added:
            yield {"type": "hits_added", "value": [analyzer._hit_as_dict(hit)
                                                   for hit in added]}
    state["queries_run"].append(query)
    if error:
        yield from _end_step(tr, entry, status="error",
                             result=f"خطای جستجو: {error}",
                             meta={"error": error, "query": query},
                             emit_state=False)
        return
    if initial:
        result = f"{len(state['hits'])} CVE یکتا یافت شد"
        if not state["hits"]:
            result = "هیچ CVEای پیدا نشد"
    else:
        result = (f"{len(found)} CVE یافت شد؛ {len(added)} مورد جدید اضافه شد "
                  f"(مجموع کاندیدها: {len(state['hits'])})")
    yield from _end_step(
        tr, entry, result=result,
        meta={"found": len(found), "added": len(added), "total": len(state["hits"])},
        emit_state=False)


def _analyze_batch_step(state: dict, tr: Trace, batch: list, user_message: str):
    """ابزار بررسی دسته‌ای CVE با مدل (تصمیم/پیش‌نیاز/بررسی/تناقض هر CVE)."""
    ids = [hit.cve_id for hit in batch]
    others = f" و {len(ids) - 1} مورد دیگر" if len(ids) > 1 else ""
    done_n = len(state["decisions"])
    total_n = len(state["hits"])
    progress = {"done": done_n, "total": total_n}
    entry = yield from _begin_step(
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
    summary = str(result_raw.get("summary") or "").strip()
    if summary:
        state["carry_summary"] = summary
    yield {"type": "decisions", "value": decisions}
    counts = Counter(str(d.get("decision") or "unknown") for d in decisions)
    bits = [f"{key}={counts.get(key, 0)}"
            for key in ("confirmed", "unknown", "ruled_out", "not_related")
            if counts.get(key)]
    result = "تصمیم‌ها: " + ("، ".join(bits) if bits else "ثبت شد")
    if error:
        yield from _end_step(
            tr, entry, status="error",
            result=f"خطای مدل ({error})؛ این دسته نامشخص ثبت شد. {result}",
            meta={"error": error, "decisions": dict(counts)},
            emit_state=False)
    else:
        yield from _end_step(
            tr, entry, result=result,
            meta={"decisions": dict(counts)}, emit_state=False)


def _conflict_step(state: dict, tr: Trace, cve_id: str):
    """ابزار بررسی تناقض منابع برای یک CVE: دسته‌بندی، مبنای تحلیل و نتیجه."""
    decision = state["decisions"].get(cve_id) or {}
    hit = state["hits_by_cve"].get(cve_id)
    conflicts = [item for item in (decision.get("conflicts") or [])
                 if isinstance(item, dict)]
    field_labels: list[str] = []
    for item in conflicts:
        label = _FIELD_LABELS.get(_conflict_field(item), "سایر")
        if label not in field_labels:
            field_labels.append(label)
    detail = "؛ ".join(
        f"{str(item.get('about') or '').strip()}: "
        f"{str(item.get('explanation') or '').strip()}"
        for item in conflicts[:2])[:500]
    entry = yield from _begin_step(
        tr, "investigate_conflicts",
        f"بررسی تناقض منابع: {cve_id} ({'، '.join(field_labels) or 'تناقض'})",
        detail=detail,
        meta={"cve": cve_id, "fields": field_labels},
        state_text=f"در حال بررسی تناقض منابع برای {cve_id} …",
        cve=[cve_id],
        call=(f'conflicts.review(cve="{cve_id}", basis="'
              f'{decision.get("basis_source") or ""}", conflicts={len(conflicts)})'))
    review = _review_conflicts(cve_id, decision, hit)
    state["conflicts_reviewed"].add(cve_id)
    state["conflict_reviews"].append(review)
    decision["conflict_review"] = review["summary"]
    yield from _end_step(
        tr, entry,
        result=review["summary"] or "تناقض منابع ثبت شد.",
        meta={"basis_source": review["basis_source"],
              "sources": review["sources"],
              "conflict_count": review["count"]},
        emit_state=False)


def _finalize_step(state: dict, tr: Trace):
    """ابزار امتیازدهی/رتبه‌بندی و اعمال قواعد پیش‌نیاز روی همه CVEها."""
    entry = yield from _begin_step(
        tr, "finalize", "امتیازدهی، رتبه‌بندی و اعمال قواعد پیش‌نیاز",
        detail=f"{len(state['decisions'])} CVE",
        state_text="در حال محاسبه احتمال صدق/ریسک/امتیاز و رتبه‌بندی…",
        call=f"analyzer.finalize_decisions(n={len(state['decisions'])})")
    ranked = analyzer._finalize_decisions(
        state["decisions"], state["hits_by_cve"], state["asset"])
    state["finalized"] = True
    old_ranks = state.get("old_ranks") or {}
    for change in state.get("changes") or []:
        cve = str(change.get("cve") or "").upper()
        old_rank = old_ranks.get(cve)
        new_rank = (state["decisions"].get(cve) or {}).get("rank")
        if isinstance(old_rank, int) and isinstance(new_rank, int) and old_rank != new_rank:
            change["from_rank"] = old_rank
            change["to_rank"] = new_rank
    yield {"type": "decisions", "value": ranked}
    counts = Counter(str(d.get("decision") or "unknown") for d in ranked)
    yield from _end_step(
        tr, entry,
        result=(f"رتبه‌بندی {len(ranked)} مورد انجام شد؛ "
                f"تأییدشده {counts.get('confirmed', 0)}، "
                f"نامشخص {counts.get('unknown', 0)}، "
                f"ردشده {counts.get('ruled_out', 0)}، "
                f"نامرتبط {counts.get('not_related', 0)}"),
        meta={"counts": dict(counts)},
        emit_state=False)


def _done_summary(counts: dict, total: int, state: dict, round_no: int) -> str:
    """متن اعلام پایان کار ایجنت (همه CVEها بررسی شدند)."""
    parts = [
        f"تأییدشده: {counts.get('confirmed', 0)}",
        f"نامشخص: {counts.get('unknown', 0)}",
        f"ردشده: {counts.get('ruled_out', 0)}",
        f"نامرتبط: {counts.get('not_related', 0)}",
    ]
    text = f"تمام شد — بررسی {total} CVE کامل شد (" + "، ".join(parts) + ")"
    reviews = len(state.get("conflict_reviews") or [])
    if reviews:
        text += f"؛ تناقض منابع برای {reviews} مورد بررسی و ثبت شد"
    requery = int(state.get("requery_attempts") or 0)
    if requery:
        text += f"؛ {requery} کوئری تکمیلی برای یافتن کاندیدهای بیشتر زده شد"
    if round_no > 1:
        text += f" (دور {round_no})"
    return text


def _finish_round(tr: Trace, state: dict, final_result: dict,
                  user_message: str, *, round_no: int,
                  existing: session.AnalysisSession | None = None):
    """گزارش را می‌سازد، رویداد پایان («تمام شد») را منتشر و نشست را ذخیره می‌کند."""
    entry = yield from _begin_step(
        tr, "report", "ساخت گزارش JSON و اعتبارسنجی قالب",
        detail="مطابق challenge/report.schema.json",
        state_text="در حال ساخت گزارش نهایی…",
        call=f"report.build_report(results={len(final_result.get('results') or [])}, round={round_no})")
    usage = {"tool_calls": int(state.get("model_calls") or 0),
             "seconds": round(time.time() - float(state.get("started_at") or time.time()), 2)}
    hit_dicts = [analyzer._hit_as_dict(hit) for hit in state.get("hits") or []]
    report_data = report.build_report(
        state.get("asset") or {}, hit_dicts,
        final_result.get("results") or [], final_result,
        usage=usage, round_no=round_no)
    errors = report.validate_report(report_data)
    final_result["report"] = report_data
    final_result["report_errors"] = errors
    yield from _end_step(
        tr, entry,
        result=(f"گزارش ساخته شد: {len(report_data.get('findings') or [])} یافته، "
                f"{len(report_data.get('ruled_out') or [])} ردشده، "
                f"{len(report_data.get('contradictions') or [])} تناقض، "
                f"خطای قالب: {len(errors)}"),
        meta={"report_errors": len(errors)},
        emit_state=False)

    counts = final_result.get("counts") or {}
    total = sum(int(value or 0) for value in counts.values())
    if not total:
        total = len(state.get("decisions") or {})
    summary_text = _done_summary(counts, total, state, round_no)

    # ردیف پایانی توالی + رویداد «تمام شد»
    done_entry = tr.begin("finish", summary_text, kind="done",
                          state_text=summary_text,
                          call=f"done(total={total}, round={round_no})")
    tr.end(done_entry, result=summary_text, status="done",
           meta={"counts": counts, "round": round_no},
           state_text=summary_text)
    yield _trace_event(done_entry)
    yield _state_event(summary_text, kind="done", tool="finish",
                       progress={"done": total, "total": total},
                       tools=tr.tools_used)

    final_result["conflict_reviews"] = state.get("conflict_reviews") or []
    final_result["trace"] = [dict(item) for item in tr.entries]
    final_result["agent"] = {
        "done": True,
        "steps": tr.seq,
        "tools_used": list(tr.tools_used),
        "tools_used_labels": [TOOL_LABELS.get(tool, tool) for tool in tr.tools_used],
        "summary": summary_text,
        "requery_attempts": int(state.get("requery_attempts") or 0),
        "conflict_reviews": len(state.get("conflict_reviews") or []),
        "round": round_no,
    }
    final_result["round"] = round_no

    # ذخیره نشست برای دورهای بعد
    if existing is not None:
        existing.asset = state.get("asset") or existing.asset
        existing.hits = state.get("hits") or existing.hits
        existing.decisions = state.get("decisions") or existing.decisions
        existing.round_no = round_no
        existing.last_answer = str(final_result.get("answer") or "")
        existing.history.append(user_message)
        session.save(existing)
    else:
        session.save(session.AnalysisSession(
            session_id=str(state.get("session_id") or uuid.uuid4().hex),
            asset=state.get("asset") or {},
            hits=state.get("hits") or [],
            decisions=state.get("decisions") or {},
            baseline=state.get("baseline") or {},
            round_no=round_no,
            last_answer=str(final_result.get("answer") or ""),
            history=[user_message],
        ))
    state["synthesized"] = True
    yield {"type": "final", "value": final_result}


def _synthesize_step(state: dict, tr: Trace, *, user_message: str,
                     observation: str, existing: session.AnalysisSession | None,
                     round_no: int, synth_kind: str):
    """ابزار جمع‌بندی نهایی (پاسخ کاربر + تناقض‌ها + دلیل توقف) و پایان دور."""
    entry = yield from _begin_step(
        tr, "synthesize", "جمع‌بندی نهایی پاسخ",
        detail="پاسخ کاربر + تناقض‌ها + دلیل توقف",
        state_text="در حال جمع‌بندی پاسخ نهایی…",
        call=(f"llm.synthesize(round={round_no}, "
              f"decisions={len(state.get('decisions') or {})})"))
    yield {"type": "status", "value": "جمع‌بندی نهایی..."}
    if synth_kind == "followup" and existing is not None:
        prompt = analyzer._build_followup_synthesis_prompt(
            existing, observation, state.get("changes") or [])
    else:
        prompt = analyzer._build_synthesis_prompt(
            user_message, state["asset"], state["decisions"],
            state["carry_summary"])
    state["model_calls"] += 1
    error = ""
    final_raw: dict = {}
    try:
        final_raw = yield from analyzer._run_json_stream(
            prompts.synthesis_prompt(), prompt, "جمع‌بندی نهایی")
    except Exception as exc:  # noqa: BLE001 - در صورت خطا خودمان پاسخ می‌سازیم
        error = str(exc)
    if not isinstance(final_raw, dict):
        final_raw = {}
    final_result = analyzer._normalize_final(
        final_raw, state["asset"], state["decisions"])
    final_result["changes"] = analyzer._merge_changes(
        final_result.get("changes"), state.get("changes") or [])
    if error:
        yield from _end_step(
            tr, entry, status="error",
            result=f"خطای مدل ({error})؛ پاسخ جایگزین ساخته شد",
            meta={"error": error}, emit_state=False)
    else:
        yield from _end_step(
            tr, entry,
            result=str(final_result.get("stop_reason") or "جمع‌بندی انجام شد")[:300],
            emit_state=False)
    yield from _finish_round(
        tr, state, final_result, user_message, round_no=round_no,
        existing=existing)


# ----------------------------------------------------------- حلقه اصلی (دور اول)
def _agent_loop(state: dict, tr: Trace, *, user_message: str, round_no: int,
                synth_kind: str, observation: str = "",
                existing: session.AnalysisSession | None = None):
    """حلقه تصمیم‌محور: در هر گام از روی وضعیت، ابزار بعدی انتخاب می‌شود."""
    while not state.get("synthesized") and state["steps"] < _MAX_STEPS:
        state["steps"] += 1
        action = _decide_next(state)
        if action == "baseline":
            yield from _baseline_step(state, tr, user_message)
            continue
        if action == "extract_asset":
            yield from _extract_asset_step(state, tr, user_message)
            continue
        if action == "kb_search":
            query = str((state.get("asset") or {}).get("search_query") or "").strip()
            if not query:
                query = str((state.get("asset") or {}).get("product") or "") or user_message
            yield from _kb_search_step(
                state, tr, query,
                reason="جستجوی اولیه بر اساس دارایی تشخیص‌داده‌شده", initial=True)
            state["search_done"] = True
            continue
        if action == "analyze_batch":
            batch = _unanalysed_hits(state)[:config.BATCH_SIZE]
            yield from _analyze_batch_step(state, tr, batch, user_message)
            continue
        if action == "investigate_conflicts":
            cve_id = sorted(_pending_conflicts(state))[0]
            yield from _conflict_step(state, tr, cve_id)
            continue
        if action == "finalize":
            yield from _finalize_step(state, tr)
            continue
        # action == "plan": داده‌محور تصمیم می‌گیریم کوئری تکمیلی بزنیم یا جمع‌بندی کنیم
        decision, reason, query = _decide_after_finalize(state, user_message)
        plan_entry = yield from _begin_step(
            tr, "plan", "تصمیم‌گیری: قدم بعدی چیست؟",
            detail=reason, kind="think", state_text=reason,
            call=(f"policy.decide_after_finalize(decisions="
                  f"{len(state.get('decisions') or {})}, "
                  f"requery_used={int(state.get('requery_attempts') or 0)})"))
        yield from _end_step(
            tr, plan_entry,
            result=(f"کوئری تکمیلی می‌زنم: {query}") if decision == "requery"
            else "همه موارد بررسی شد؛ می‌روم به جمع‌بندی نهایی",
            meta={"action": decision}, emit_state=False)
        if decision == "requery" and query:
            state["requery_attempts"] += 1
            yield from _kb_search_step(
                state, tr, query,
                reason=(f"کوئری تکمیلی {state['requery_attempts']} از "
                        f"{state['max_requery']} — {reason}"),
                initial=False)
            state["finalized"] = False
            continue
        yield from _synthesize_step(
            state, tr, user_message=user_message, observation=observation,
            existing=existing, round_no=round_no, synth_kind=synth_kind)
        return


def _fallback_finish(state: dict, tr: Trace, *, user_message: str,
                     round_no: int,
                     existing: session.AnalysisSession | None = None):
    """اگر به هر دلیلی حلقه زود تمام شد: امتیازدهی و ساخت پاسخ جایگزین."""
    if not state.get("finalized"):
        yield from _finalize_step(state, tr)
    final_result = analyzer._normalize_final(
        {}, state.get("asset") or {}, state.get("decisions") or {})
    final_result["changes"] = analyzer._merge_changes(
        final_result.get("changes"), state.get("changes") or [])
    yield from _finish_round(
        tr, state, final_result, user_message, round_no=round_no,
        existing=existing)


# --------------------------------------------------------------- دور اول (کامل)
def stream_initial(user_message: str,
                   session_id: str) -> Generator[dict, None, None]:
    """اجرای ایجنت برای پیام اول: تشخیص -> جستجو -> بررسی -> تناقض -> گزارش."""
    tr = Trace()
    yield {"type": "session", "value": session_id}
    state = _new_state(session_id, round_no=1)
    yield from _agent_loop(state, tr, user_message=user_message, round_no=1,
                           synth_kind="initial")
    if not state.get("synthesized"):
        yield from _fallback_finish(state, tr, user_message=user_message, round_no=1)


# ----------------------------------------------------- دورهای بعد (مشاهده جدید)
def stream_followup(existing: session.AnalysisSession,
                    observation: str) -> Generator[dict, None, None]:
    """دور بعد: دامنه بازبینی از روی مشاهده جدید انتخاب و همان CVEها بازبینی می‌شوند."""
    tr = Trace()
    round_no = existing.round_no + 1

    yield {"type": "session", "value": existing.session_id}
    yield {"type": "asset", "value": existing.asset}

    decisions = existing.decisions
    hits_by_cve = {hit.cve_id.upper(): hit for hit in existing.hits}
    old_ranks = {cve_id: decision.get("rank")
                 for cve_id, decision in decisions.items()}
    unknown_ids = sorted(
        cve_id for cve_id, decision in decisions.items()
        if str(decision.get("decision") or "") == "unknown")
    mentioned = sorted({
        match.upper() for match in CVE_ID_RE.findall(observation or "")
        if match.upper() in decisions})
    scope = mentioned or unknown_ids

    yield {"type": "resume", "value": {
        "round": round_no,
        "total": len(decisions),
        "unknown": len(unknown_ids),
        "unchanged": len(decisions) - len(unknown_ids),
        "scope": len(scope),
    }}

    state = _new_state(existing.session_id, round_no=round_no)
    state.update({
        "mode": "followup",
        "started_at": time.time(),
        "baseline_done": True,
        "baseline": existing.baseline or {},
        "asset": existing.asset,
        "search_done": True,
        "hits": existing.hits,
        "hits_by_cve": hits_by_cve,
        "decisions": decisions,
        "max_requery": 0,
        "finalized": False,
        "old_ranks": old_ranks,
        "conflicts_reviewed": {
            cve_id for cve_id, decision in decisions.items()
            if str(decision.get("conflict_review") or "").strip()
        },
    })

    # ابزار تحلیل مشاهده: انتخاب دامنه بازبینی از روی داده
    entry = yield from _begin_step(
        tr, "observe", "تحلیل مشاهده جدید کاربر",
        detail=observation[:300],
        state_text=f"در حال تحلیل مشاهده جدید (دور {round_no})…",
        call=(f"observe.select(round={round_no}, "
              f"mentioned={len(mentioned)}, unknown={len(unknown_ids)})"))
    if mentioned:
        reason = (f"مشاهده به {len(mentioned)} CVE مشخص اشاره دارد؛ همان‌ها "
                  f"(از {len(decisions)} مورد) بازبینی می‌شوند.")
    elif unknown_ids:
        reason = (f"{len(unknown_ids)} CVE نامشخص از {len(decisions)} مورد برای "
                  "بازبینی انتخاب شد.")
    else:
        reason = "همه CVEها قبلاً تعیین وضعیت شده‌اند؛ موردی برای بازبینی نیست."
    yield from _end_step(tr, entry, result=reason,
                         meta={"scope": scope, "mentioned": mentioned},
                         emit_state=False)

    if scope:
        batches = [scope[i:i + config.BATCH_SIZE]
                   for i in range(0, len(scope), config.BATCH_SIZE)]
        for batch_index, batch_ids in enumerate(batches, start=1):
            batch_hits = [hits_by_cve[cve_id] for cve_id in batch_ids
                          if cve_id in hits_by_cve]
            others = f" و {len(batch_ids) - 1} مورد دیگر" if len(batch_ids) > 1 else ""
            entry = yield from _begin_step(
                tr, "analyze_batch",
                f"بازبینی {batch_ids[0]}{others} بر اساس مشاهده جدید",
                detail=(f"CVEها: {'، '.join(batch_ids)} | "
                        f"دسته {batch_index} از {len(batches)}"),
                meta={"cves": batch_ids, "batch": batch_index},
                state_text=(f"در حال بازبینی {batch_ids[0]}{others} "
                            f"({batch_index} از {len(batches)}) …"),
                progress={"done": (batch_index - 1) * config.BATCH_SIZE,
                          "total": len(scope)},
                cve=batch_ids,
                call=(f"llm.followup_check(cves=[{', '.join(batch_ids)}], "
                      f"round={round_no})"))
            prompt = analyzer._build_followup_prompt(
                existing, observation, batch_ids, hits_by_cve)
            state["model_calls"] += 1
            error = ""
            result_raw: dict = {}
            try:
                result_raw = yield from analyzer._run_json_stream(
                    prompts.followup_evidence_prompt(), prompt,
                    f"بازبینی {batch_ids[0]}{others}")
                normalized = analyzer._normalize_decisions(
                    result_raw.get("decisions"), batch_hits, existing.asset)
            except Exception as exc:  # noqa: BLE001 - خطای یک دسته تحلیل را متوقف نکند
                error = str(exc)
                yield {"type": "notice",
                       "value": f"خطا در بازبینی {batch_ids[0]}{others}: {exc}"}
                normalized = []
            if not isinstance(result_raw, dict):
                result_raw = {}
            batch_updated: list[dict] = []
            for decision in normalized:
                cve_id = decision["cve_id"]
                if cve_id not in decisions:
                    continue
                previous = decisions.get(cve_id) or {}
                if previous.get("decision") != decision["decision"]:
                    state["changes"].append({
                        "cve": cve_id,
                        "reason": decision.get("reason") or "بر اساس مشاهده جدید",
                    })
                decisions[cve_id] = decision
                batch_updated.append(decision)
            state["finalized"] = False
            if batch_updated:
                yield {"type": "decisions", "value": batch_updated}
            counts = Counter(str(d.get("decision") or "unknown")
                             for d in batch_updated)
            bits = [f"{key}={counts.get(key, 0)}"
                    for key in ("confirmed", "unknown", "ruled_out", "not_related")
                    if counts.get(key)]
            if error:
                yield from _end_step(
                    tr, entry, status="error",
                    result=f"خطای مدل ({error})", meta={"error": error},
                    emit_state=False)
            else:
                yield from _end_step(
                    tr, entry,
                    result=("تصمیم‌ها: " + "، ".join(bits)) if bits else "بررسی انجام شد",
                    meta={"decisions": dict(counts)}, emit_state=False)

    # ادامه با حلقه داده‌محور: تناقض‌ها -> امتیازدهی -> تصمیم -> جمع‌بندی
    yield from _agent_loop(state, tr, user_message=observation,
                           round_no=round_no, synth_kind="followup",
                           observation=observation, existing=existing)
    if not state.get("synthesized"):
        yield from _fallback_finish(state, tr, user_message=observation,
                                    round_no=round_no, existing=existing)
