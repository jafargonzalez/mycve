"""زیرساخت مشترک ابزارهای ایجنت: ثبت توالی کارها (Trace) و رویدادهای trace/state."""
from __future__ import annotations

import time

# برچسب فارسی ابزارها (برای نمایش کنار نام فنی ابزار در بخش زرد توالی کارها)
TOOL_LABELS = {
    "baseline": "بیس‌لاین قطعی",
    "extract_asset": "تحلیل ورودی",
    "kb_search": "جستجوی پایگاه دانش",
    "analyze_batch": "بررسی CVE با مدل",
    "add_cve": "افزودن CVE ارجاع‌شده",
    "extract_version": "استخراج بازه از توضیحات",
    "investigate_conflicts": "بررسی تناقض منابع",
    "finalize": "امتیازدهی و رتبه‌بندی",
    "plan": "تصمیم‌گیری",
    "synthesize": "جمع‌بندی پاسخ",
    "report": "ساخت گزارش",
    "observe": "تحلیل مشاهده جدید",
    "finish": "پایان",
}

# برچسب فارسی دسته‌های تناقض منابع
FIELD_LABELS = {
    "cvss": "CVSS",
    "severity": "شدت",
    "cwe": "CWE",
    "version_range": "بازه نسخه",
    "other": "سایر",
}


def clock() -> str:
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
            "started_at": clock(),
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
        entry["finished_at"] = clock()
        if title:
            entry["title"] = title
        if meta:
            entry["meta"] = {**(entry.get("meta") or {}), **meta}
        if state_text is not None:
            self.state_text = state_text
        return entry


def trace_event(entry: dict) -> dict:
    """رویداد SSE یک ردیف توالی (نسخه کپی برای جلوگیری از تغییر پس از ارسال)."""
    return {"type": "trace", "value": dict(entry)}


def state_event(text: str, *, kind: str = "info", tool: str | None = None,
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


def begin_step(tr: Trace, tool: str, title: str, detail: str = "", *,
               kind: str = "tool", meta: dict | None = None,
               state_text: str = "", progress: dict | None = None,
               cve: list[str] | None = None, call: str = ""):
    """شروع یک گام: ثبت و ارسال رویداد trace + state؛ دیکشنری گام را return می‌کند."""
    entry = tr.begin(tool, title, detail, kind=kind, meta=meta,
                     state_text=state_text or title, call=call)
    yield trace_event(entry)
    yield state_event(state_text or title,
                      kind="tool" if kind == "tool" else kind,
                      tool=tool, progress=progress, cve=cve)
    return entry


def end_step(tr: Trace, entry: dict, *, result: str = "", status: str = "done",
             meta: dict | None = None, title: str | None = None,
             state_text: str | None = None, progress: dict | None = None,
             cve: list[str] | None = None, emit_state: bool = True):
    """پایان یک گام: به‌روزرسانی رویداد trace و (در صورت نیاز) state."""
    tr.end(entry, result=result, status=status, meta=meta, title=title,
           state_text=state_text)
    yield trace_event(entry)
    if emit_state:
        text = state_text or (
            f"{entry.get('tool_label')}: {result}" if result else entry.get("title") or "")
        yield state_event(text,
                          kind="tool" if status == "done" else "error",
                          tool=entry.get("tool"), progress=progress, cve=cve)
