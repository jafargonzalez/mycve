"""ابزار observe: تحلیل مشاهده جدید کاربر در دورهای بعد (انتخاب دامنه بازبینی و بازبینی نامشخص‌ها)."""
from __future__ import annotations

import re
from collections import Counter

from agent import analyzer, config, prompts, query_builder, session

from . import common
from .policy import CVE_ID_RE

# نسخه بسته نصبی توزیع در خروجی dpkg/apt (مثل 1:8.9p1-3ubuntu0.10)
_PKG_INSTALLED_RE = re.compile(
    r"(?<![\w.])((?:\d+:)?\d[\w.+~]*-[\w.+~]*(?:ubuntu|deb\d|el\d|ds\d|amzn|\+esm|~)[\w.+~]*)",
    re.I)
# بنر توزیع در متن مشاهده (مثل "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")
_BANNER_VERSION_RE = re.compile(
    r"[A-Za-z]+_?(\d[\w.]+p\d[a-z]?)\s+[A-Za-z]+-(\d[\w.+~]*(?:ubuntu|deb\d|el\d)[\w.+~]*)",
    re.I)

# نشانه‌ی متنی نسخه‌ی محصول در متن آزاد: 16.7.2 | 7.2.5 | v7.2.5 | 13.1-49.15 | 2.4.49 | 2023.11.3
# (نسخه‌ی چهارجزئی/آی‌پی و رشته‌های چسبیده به نام بسته مثل 1:8.9p1-3ubuntu0.10 عمداً گرفته نمی‌شوند)
_VERSION_TOKEN_RE = re.compile(
    r"(?<![\w.:-])[vV]?(\d+(?:\.\d+){1,2}(?:-\d+(?:\.\d+)*)?)(?![\w.:-])")
# واژه‌هایی که مجاورت‌شان نشان می‌دهد آن عدد «نسخه‌ی محصول» است، نه هر عدد دیگر متن
_VERSION_CONTEXT = (
    "نسخه", "ورژن", "version", "build", "ارتقا", "ارتقاء", "آپدیت", "آپگرید",
    "به‌روز", "به روز", "به‌روزرسانی", "upgrade", "update", "بسته", "package",
)
# پنجره‌ی جستجوی واژه‌های نشانه‌ی نسخه، حوالی خودِ عدد
_VERSION_CONTEXT_WINDOW = 40

# قطبیت جمله برای تشخیص «تناقض مشاهده‌ی جدید با مشاهده‌های قبلی»
_NEGATION_MARKERS = (
    "نیست", "نیستند", "ندارد", "ندارند", "نمی‌دهد", "نمیدهد", "نمی‌دهند",
    "غیرفعال", "غیر فعال", "بدون ", "بسته است", "بسته شد", "حذف", "پاک شد",
    "غیرفعال شد", "از کار افتاد", "رد شد", "disabled", "not installed",
    "not enabled", "absent", "turned off", "no longer",
)
_AFFIRM_MARKERS = (
    "هست", "هستند", "دارد", "دارند", "فعال است", "فعال شد", "فعال‌اند",
    "اجباری است", "باز است", "نصب است", "در دسترس است", "enabled", "installed",
    "active", "present", "available", "turned on",
)
# واژه‌های دستوری/عمومی که «موضوع» مشترک حساب نمی‌شوند
_TOPIC_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "was", "are", "has",
    "نشان", "دهد", "شده", "است", "هست", "دارد", "همه", "برای", "روی", "این",
    "آن", "یک", "میشود", "را", "با", "در", "از", "به", "که", "و",
    "توی", "داخل", "طبق", "فقط", "قبل", "بعد", "باره", "درباره", "میگوید",
}


def _observation_version(text: str) -> str:
    """استخراج نسخه‌ی محصول از متن آزاد مشاهده (قاعده‌ی کلی، مستقل از قالب پیام)."""
    text = str(text or "")
    for match in _VERSION_TOKEN_RE.finditer(text):
        start, end = match.span()
        window = text[max(0, start - _VERSION_CONTEXT_WINDOW):
                      min(len(text), end + _VERSION_CONTEXT_WINDOW)].lower()
        if any(marker in window for marker in _VERSION_CONTEXT):
            return match.group(1)
    return ""


def _apply_observation_versions(asset: dict, observation: str) -> str:
    """نسخه‌ی باینری در حال اجرا (بنر) و بسته‌ی نصب‌شده (dpkg) را از مشاهده به‌روز کن.

    بنر نسخه‌ی پروسه‌ی در حال اجرا را می‌گوید و dpkg نسخه‌ی روی دیسک؛ این دو
    می‌توانند با هم نخوانند (بسته وصله شده ولی سرویس ری‌استارت نشده).
    """
    if not asset:
        return ""
    text = str(observation or "")
    banner = _BANNER_VERSION_RE.search(text)
    if banner:
        asset["version"] = asset.get("version") or banner.group(1)
        asset["running_package_version"] = f"{banner.group(1)}-{banner.group(2)}"
    pkg = _PKG_INSTALLED_RE.search(text)
    if pkg:
        asset["package_version"] = pkg.group(1)
    if banner or pkg:
        return ""
    version = _observation_version(text)
    if version and version != str(asset.get("version") or "").strip():
        asset["version"] = version
        return version
    return ""


def upgrade_asset_evidence(asset: dict, observation: str) -> dict:
    """اگر مشاهده جدید نسخه را از منبع معتبر (System Information/بسته) یا بنر سرویس تأیید کند،
    کیفیت شاهد نسخه را «قوی» می‌کند و نسخه‌های در حال اجرا/نصب‌شده را به‌روز می‌کند.

    هر نسخه‌ای که خودِ کاربر از سیستمش اعلام کند (ارتقا، داشبورد، خروجی دستور) شاهد
    قوی است، مگر اینکه صریحاً از جایی قابل ویرایش مثل پاورقی/بنر صفحه‌ی ورود آمده باشد.
    """
    version_before = str((asset or {}).get("version") or "").strip()
    changed = _apply_observation_versions(asset, observation)
    evidence, hint = query_builder.detect_version_evidence(observation)
    if not asset:
        return asset
    if evidence == "strong":
        asset["version_evidence"] = "strong"
        asset["version_evidence_hint"] = hint
        asset["version_confirmed_by"] = str(observation or "")[:200]
    elif changed and evidence != "weak" and version_before != changed:
        asset["version_evidence"] = "strong"
        asset["version_evidence_hint"] = hint or "observation"
        asset["version_confirmed_by"] = str(observation or "")[:200]
    return asset


def _topics(text: str) -> set[str]:
    """واژه‌های «موضوعی» متن (لاتین ≥۳ نویسه و فارسی ≥۳ نویسه) بدون واژه‌های دستوری."""
    words = re.findall(r"[A-Za-z][A-Za-z0-9_.-]{2,}|[\u0600-\u06FF]{3,}", str(text or ""))
    return {word.lower() for word in words if word.lower() not in _TOPIC_STOPWORDS}


def _polarity(text: str) -> set[str]:
    """قطبیت مثبت/منفی متن («فعال است» = pos، «غیرفعال است» = neg).

    ابتدا نشانه‌های منفی پوشانده می‌شوند تا «غیرفعال» با «فعال» اشتباه نشود.
    """
    low = str(text or "").lower()
    out: set[str] = set()
    masked = low
    for marker in _NEGATION_MARKERS:
        if marker in masked:
            out.add("neg")
            masked = masked.replace(marker, " ")
    if any(marker in masked for marker in _AFFIRM_MARKERS):
        out.add("pos")
    return out


def observation_conflicts_with_history(history: list[str], observation: str) -> bool:
    """آیا مشاهده‌ی جدید با یکی از پیام‌های قبلی تناقض دارد؟ (قاعده‌ی کلی)

    شرط: هر دو درباره‌ی یک موضوع مشترک حرف بزنند ولی قطبیت‌شان مخالف باشد
    (یکی می‌گوید هست/فعال/باز است و دیگری می‌گوید نیست/غیرفعال/بسته است).
    """
    new_topics = _topics(observation)
    new_polarity = _polarity(observation)
    if not new_topics or not new_polarity:
        return False
    for old in history or []:
        old_polarity = _polarity(old)
        if not old_polarity:
            continue
        if new_polarity & old_polarity:
            continue
        if new_topics & _topics(old):
            return True
    return False


def select_scope(decisions: dict, observation: str, *,
                 review_all: bool = False) -> tuple[list[str], list[str], list[str]]:
    """دامنه بازبینی: CVEهای ذکرشده در مشاهده، و در نبود آن همه CVEهای نامشخص.

    اگر در این دور «ورودی‌های تصمیم» عوض شده باشند (نسخه/شاهد دارایی تغییر کرد یا
    مشاهده با مشاهده‌های قبلی تناقض داشت) همه‌ی CVEها — از جمله موارد قبلاً
    تأییدشده/ردشده — بازبینی می‌شوند، چون پیش‌نیازهایشان می‌تواند عوض شده باشد.

    خروجی: (scope, mentioned, unknown_ids)
    """
    unknown_ids = sorted(
        cve_id for cve_id, decision in decisions.items()
        if str(decision.get("decision") or "") == "unknown")
    mentioned = sorted({
        match.upper() for match in CVE_ID_RE.findall(observation or "")
        if match.upper() in decisions})
    if review_all:
        return sorted(decisions), mentioned, unknown_ids
    return (mentioned or unknown_ids), mentioned, unknown_ids


def refresh_search_query(asset: dict) -> None:
    """کوئری جستجوی دارایی را با نسخه‌ی تازه‌کشف‌شده بازسازی کن.

    تا وقتی نسخه معلوم نبود، کوئری دور اول فقط نام محصول را داشت؛ با روشن شدن
    نسخه، کوئری نسخه‌دار (نام استاندارد محصول + نسخه) مبنای جستجوی تکمیلی می‌شود.
    """
    if not asset:
        return
    version = str(asset.get("version") or "").strip()
    if not version:
        return
    name = str(asset.get("product") or "").strip()
    key = str(asset.get("product_key") or "").strip().lower()
    if key:
        try:
            from src.products import BY_KEY
            name = str(getattr(BY_KEY.get(key), "name", "") or "").strip() or name
        except Exception:  # noqa: BLE001 - نبود کاتالوگ مانع کار نیست
            pass
    if not name:
        return
    asset["search_query"] = f"{name} {version} vulnerabilities CVE"


def run(state: dict, tr: common.Trace, *, existing: session.AnalysisSession,
        observation: str, decisions: dict, hits_by_cve: dict, round_no: int,
        review_all: bool = False, review_reason: str = ""):
    """ابزار تحلیل مشاهده جدید: انتخاب دامنه از روی داده و بازبینی CVEها با مدل."""
    scope, mentioned, unknown_ids = select_scope(decisions, observation,
                                                 review_all=review_all)

    # ابزار تحلیل مشاهده: انتخاب دامنه بازبینی از روی داده
    entry = yield from common.begin_step(
        tr, "observe", "تحلیل مشاهده جدید کاربر",
        detail=observation[:300],
        state_text=f"در حال تحلیل مشاهده جدید (دور {round_no})…",
        call=(f"observe.select(round={round_no}, "
              f"mentioned={len(mentioned)}, unknown={len(unknown_ids)})"))
    if review_all:
        reason = (f"ورودی‌های تصمیم در این دور عوض شد"
                  f"{(' — ' + review_reason) if review_reason else ''}؛ "
                  f"همه‌ی {len(scope)} CVE (از جمله تأییدشده/ردشده) برای بازبینی "
                  "پیش‌نیازهایشان انتخاب شدند.")
    elif mentioned:
        reason = (f"مشاهده به {len(mentioned)} CVE مشخص اشاره دارد؛ همان‌ها "
                  f"(از {len(decisions)} مورد) بازبینی می‌شوند.")
    elif unknown_ids:
        reason = (f"{len(unknown_ids)} CVE نامشخص از {len(decisions)} مورد برای "
                  "بازبینی انتخاب شد.")
    else:
        reason = "همه CVEها قبلاً تعیین وضعیت شده‌اند؛ موردی برای بازبینی نیست."
    yield from common.end_step(tr, entry, result=reason,
                               meta={"scope": scope, "mentioned": mentioned,
                                     "review_all": review_all},
                               emit_state=False)

    if scope:
        batches = [scope[i:i + config.BATCH_SIZE]
                   for i in range(0, len(scope), config.BATCH_SIZE)]
        for batch_index, batch_ids in enumerate(batches, start=1):
            batch_hits = [hits_by_cve[cve_id] for cve_id in batch_ids
                          if cve_id in hits_by_cve]
            others = f" و {len(batch_ids) - 1} مورد دیگر" if len(batch_ids) > 1 else ""
            entry = yield from common.begin_step(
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
                existing, observation, batch_ids, hits_by_cve,
                review_all=review_all)
            state["model_calls"] += 1
            error = ""
            result_raw: dict = {}
            try:
                result_raw = yield from analyzer._run_json_stream(
                    prompts.followup_evidence_prompt(), prompt,
                    f"بازبینی {batch_ids[0]}{others}")
                normalized = analyzer._normalize_decisions(
                    result_raw.get("decisions"), batch_hits, existing.asset)
                analyzer.apply_observation_rules(normalized, observation)
                if isinstance(result_raw, dict):
                    analyzer.queue_add_cves(state, result_raw.get("add_cves"))
                    analyzer.queue_extract_versions(
                        state, result_raw.get("extract_versions"))
                    raw_decisions = result_raw.get("decisions")
                    if isinstance(raw_decisions, list):
                        for item in raw_decisions:
                            if not isinstance(item, dict):
                                continue
                            if item.get("add_cves"):
                                analyzer.queue_add_cves(
                                    state, item.get("add_cves"),
                                    source_cve=str(item.get("cve_id") or ""))
                            if item.get("extract_versions"):
                                analyzer.queue_extract_versions(
                                    state, item.get("extract_versions"))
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
                yield from common.end_step(
                    tr, entry, status="error",
                    result=f"خطای مدل ({error})", meta={"error": error},
                    emit_state=False)
            else:
                yield from common.end_step(
                    tr, entry,
                    result=("تصمیم‌ها: " + "، ".join(bits)) if bits else "بررسی انجام شد",
                    meta={"decisions": dict(counts)}, emit_state=False)
    return scope
