"""ابزارهای ایجنت CVE (حلقه داده‌محور `agent/agent_loop.py`).

هر ابزار ایجنت در یک ماژول جدا در همین پوشه پیاده‌سازی شده و به‌صورت
ژنراتور، رویدادهای SSE (`trace` و `state`) را برای UI تولید می‌کند.
حلقه اصلی در `agent/agent_loop.py` فقط بر اساس وضعیت تصمیم می‌گیرد کدام
ابزار بعدی اجرا شود.

ابزارها (به ترتیب توالی معمول):

    baseline               مقایسه قطعی نسخه (بدون مدل)
    extract_asset          تحلیل ورودی و تشخیص محصول/نسخه با مدل
    kb_search              جستجوی هیبریدی در پایگاه دانش (Qdrant)
    analyze_batch          بررسی دسته‌ای CVEها با مدل
    add_cve                افزودن CVE ارجاع‌شده در توضیحات به فهرست بررسی
    extract_version        استخراج اعتبارسنجی‌شده بازه نسخه از متن توضیحات
    investigate_conflicts  بررسی و ثبت تناقض منابع برای یک CVE
    finalize               امتیازدهی، رتبه‌بندی و اعمال قواعد پیش‌نیاز
    plan                   تصمیم‌گیری داده‌محور (کوئری تکمیلی یا جمع‌بندی)
    synthesize             جمع‌بندی نهایی پاسخ کاربر
    report                 ساخت گزارش JSON مطابق قالب چالش
    observe                تحلیل مشاهده جدید کاربر (دورهای بعد)
    finish                 اعلام پایان («تمام شد»)، ذخیره نشست و رویداد final

اجرای سرور:

    .\\.venv\\Scripts\\python.exe -m uvicorn agent.app:app --host 127.0.0.1 --port 8100
"""
from __future__ import annotations

from .common import FIELD_LABELS, TOOL_LABELS, Trace

__all__ = ["FIELD_LABELS", "TOOL_LABELS", "Trace"]
