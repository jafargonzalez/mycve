"""سیاست داده‌محور ایجنت: وضعیت اولیه، انتخاب ابزار بعدی و تصمیم کوئری تکمیلی."""
from __future__ import annotations

import re
import time
from collections import Counter

# الگوی شناسه CVE در متن کاربر/مشاهده
CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# -------------------------------------------------------------------- گسترش کوئری
# کلاس‌های عمومی آسیب‌پذیری برای کوئری تکمیلیِ جستجوی پایگاه دانش. وقتی جستجوی
# اولیه (محصول + نسخه) کاندیدای «در بازه» کافی ندارد، با افزودن این اصطلاح‌ها
# جستجوی تکمیلی انجام می‌شود تا CVEهای واقعی که فقط با توصیف/نوع آسیب‌پذیری
# بازیابی می‌شوند جا نیفتند (بدون وابستگی به نام محصول یا سناریوی خاص).
VULN_CLASS_TERMS = (
    "account takeover",
    "password reset",
    "unverified email",
    "authentication bypass",
    "remote code execution",
    "privilege escalation",
    "path traversal",
    "deserialization",
    "out-of-bounds write",
    "information disclosure",
)
# آستانهٔ «کم بودن» کاندیدای در بازه در جستجوی اولیه (کمتر از این مقدار => گسترش)
EXPANSION_MIN_IN_RANGE = 3
# سهم حداقلی حکم out_of_range بین نتایج اولیه: اگر بیشتر نتایج «خارج از بازه» باشند
# یعنی جستجو CVEهای همین محصول را آورده ولی نتوانسته مورد در بازه را پیدا کند
EXPANSION_MIN_OUT_OF_RANGE_SHARE = 0.5
# حداکثر تعداد کوئری‌های واژگانی (عبارت‌های آسیب‌پذیری) در هر دور
EXPANSION_MAX_QUERIES = 10
# حداکثر تعداد کوئری‌های کلاس‌ضعف که مدل در بسط می‌سازد (ترجمه/سند فرضی جدا حساب می‌شوند)
EXPANSION_MAX_MODEL_QUERIES = 8
# حداکثر تعداد کوئری‌هایی که مدل برای بسط می‌سازد (ترجمه + سند فرضی)
EXPANSION_MAX_HYDE_QUERIES = 2
# سقف کل کوئری‌های بسط در هر دور (مدل + واژگانی + سند فرضی)
EXPANSION_MAX_TOTAL_QUERIES = 14
# حداکثر کاندیدایی که از هر کوئری گسترش نگه داشته می‌شود (برای پوشش کلاس‌های عمیق‌تر)
EXPANSION_PER_QUERY = 4
# حداکثر کاندیدای جدیدی که از گسترش در کل یک دور اضافه می‌شود (نسخه معلوم)
EXPANSION_MAX_ADDED = 24
# بدون نسخه: از هر کوئری HyDE چند کاندیدای اول برداشته می‌شود و سقف کل آن
EXPANSION_DEEP_SLICE = 4
EXPANSION_MAX_ADDED_UNKNOWN = 24


def new_state(session_id: str, round_no: int) -> dict:
    """ساخت وضعیت اولیه اجرای ایجنت."""
    return {
        "mode": "initial",
        "started_at": time.time(),
        "search_limit": 0,
        "model_calls": 0,
        "steps": 0,
        "session_id": session_id,
        "round_no": round_no,
        "baseline_done": False,
        "baseline": {},
        "asset": {},
        "search_done": False,
        "expansion_done": False,
        "hits": [],
        "hits_by_cve": {},
        "decisions": {},
        "carry_summary": "",
        "queries_run": [],
        "requery_attempts": 0,
        "max_requery": 1,
        "pending_add_cves": [],
        "added_cves": [],
        "max_added_cves": 15,
        "pending_extract_versions": [],
        "extracted_versions": [],
        "max_extract_versions": 15,
        "conflicts_reviewed": set(),
        "conflict_reviews": [],
        "finalized": False,
        "synthesized": False,
        "changes": [],
        "old_ranks": {},
    }


def unanalysed_hits(state: dict) -> list:
    """کاندیدهای پیدا شده که هنوز تصمیم ندارند."""
    decisions = state.get("decisions") or {}
    return [hit for hit in (state.get("hits") or [])
            if hit.cve_id.upper() not in decisions]


def pending_add_cves(state: dict) -> list[dict]:
    """CVEهای ارجاع‌شده‌ای که مدل درخواست افزودن‌شان را داده و هنوز اضافه نشده‌اند."""
    queue = state.get("pending_add_cves") or []
    return [item for item in queue if isinstance(item, dict) and item.get("cve_id")]


def pending_extract_versions(state: dict) -> list[dict]:
    """CVEهایی که مدل درخواست استخراج بازه نسخه از متن توضیحات‌شان را داده است."""
    queue = state.get("pending_extract_versions") or []
    return [item for item in queue if isinstance(item, dict) and item.get("cve_id")]


def pending_conflicts(state: dict) -> list[str]:
    """CVEهایی که تناقض منابع دارند ولی هنوز بررسی نشده‌اند."""
    reviewed = state.get("conflicts_reviewed") or set()
    out: list[str] = []
    for cve_id, decision in (state.get("decisions") or {}).items():
        if (decision.get("conflicts") or []) and cve_id not in reviewed:
            out.append(cve_id)
    return out


def decide_next(state: dict) -> str:
    """تصمیم داده‌محور درباره قدم بعدی بر اساس وضعیت فعلی اجرا."""
    if not state.get("baseline_done"):
        return "baseline"
    if not state.get("asset"):
        return "extract_asset"
    if not state.get("search_done"):
        return "kb_search"
    if pending_add_cves(state) and len(state.get("added_cves") or []) < int(state.get("max_added_cves") or 15):
        return "add_cve"
    if (pending_extract_versions(state)
            and len(state.get("extracted_versions") or []) < int(state.get("max_extract_versions") or 15)):
        return "extract_version"
    if unanalysed_hits(state):
        return "analyze_batch"
    if pending_conflicts(state):
        return "investigate_conflicts"
    if not state.get("finalized"):
        return "finalize"
    return "plan"


def expansion_queries(state: dict, user_message: str) -> list[str]:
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


def decide_after_finalize(state: dict,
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
    candidates = expansion_queries(state, user_message)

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
