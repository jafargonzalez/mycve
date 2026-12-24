"""ابزار kb_search: جستجوی هیبریدی در پایگاه دانش (Qdrant) و افزودن کاندیدهای جدید."""
from __future__ import annotations

from agent import analyzer, config, prompts, search, version_hint

from . import common, policy


def _verdict(asset: dict, hit) -> str:
    """حکم قطعی نسخه‌ی یک CVE برای دارایی (برای اولویت‌بندی کاندیدای گسترش)."""
    return version_hint.compare(asset or {}, analyzer._hit_for_compare(hit)).verdict


def _needs_expansion(asset: dict, hits: list) -> bool:
    """آیا جستجوی اولیه کاندیدای «در بازهٔ» کافی/مهم نداشته است؟

    شرط‌ها: محصول معلوم باشد، کاربر خودش CVE مشخص نداده باشد و نتایج اولیه خالی نباشد.
    با نسخهٔ معلوم: بیشتر نتایج باید «خارج از بازه» باشند (یعنی جستجو CVEهای همین
    محصول را آورده ولی مورد در بازه را پیدا نکرده) و یکی از این دو هم برقرار باشد:
      - تعداد CVEهای «در بازه» کمتر از آستانه باشد؛
      - هیچ کدام از CVEهای «در بازه» در کاتالوگ KEV (بهره‌برداری‌شدهٔ واقعی) نباشد.
    بدون نسخه: حکم نسخه‌ای قابل محاسبه نیست؛ بسط واژگانی (ترجمه + سند فرضی) انجام
    می‌شود تا کاندیداهای مرتبط از راه واژگان مشاوره‌ها پیدا شوند.
    """
    if not str((asset or {}).get("product") or "").strip():
        return False
    if (asset or {}).get("cve_ids"):
        return False
    if not hits:
        return False
    if not str((asset or {}).get("version") or "").strip():
        return True
    verdicts = [_verdict(asset, hit) for hit in hits]
    in_range = sum(1 for verdict in verdicts if verdict == "in_range")
    kev_in_range = any(
        getattr(hit, "kev", False)
        for hit, verdict in zip(hits, verdicts) if verdict == "in_range")
    if in_range >= policy.EXPANSION_MIN_IN_RANGE and kev_in_range:
        return False
    out_of_range = sum(1 for verdict in verdicts if verdict == "out_of_range")
    return (out_of_range / len(verdicts)) >= policy.EXPANSION_MIN_OUT_OF_RANGE_SHARE


def _expansion_base(asset: dict) -> str:
    """مبنای کوئری گسترش: نام استاندارد محصول از کاتالوگ + نسخه (در صورت وجود).

    نام آزاد مدل (مثل «FortiGate SSL-VPN») ممکن است با نامی که رکوردهای پایگاه
    دانش با آن ایندکس شده‌اند («Fortinet FortiOS») نخواند؛ وقتی product_key از
    تشخیص قطعی معلوم است، نام استاندارد همان محصول مبنا قرار می‌گیرد.
    """
    asset = asset or {}
    product = str(asset.get("product") or "").strip()
    key = str(asset.get("product_key") or "").strip().lower()
    name = ""
    if key:
        try:
            from src.products import BY_KEY
            catalog_entry = BY_KEY.get(key)
            name = str(getattr(catalog_entry, "name", "") or "").strip()
        except Exception:  # noqa: BLE001 - نبود کاتالوگ مانع کار نیست
            name = ""
    version = str(asset.get("version") or "").strip()
    return " ".join(part for part in (name or product, version) if part)


def _hyde_prompt(asset: dict) -> str:
    """ورودی مدل برای بسط کوئری: پیام کاربر + دارایی تشخیص‌داده‌شده."""
    return "\n".join([
        "پیام کاربر:",
        str(asset.get("input_text") or ""),
        "",
        "دارایی تشخیص‌داده‌شده:",
        f"- محصول: {asset.get('product') or 'نامشخص'}",
        f"- نسخه: {asset.get('version') or 'نامشخص'}",
        f"- توزیع: {asset.get('distro') or 'نامشخص'}",
        f"- کلیدواژه‌های استخراج‌شده: {', '.join(asset.get('keywords') or []) or '—'}",
    ])


def _generate_hyde(state: dict, tr: common.Trace, asset: dict):
    """تولید واژگان/سند فرضی با مدل: ترجمهٔ کامل پیام + مشاورهٔ فرضی + کوئری‌ها."""
    entry = yield from common.begin_step(
        tr, "kb_search", "بسط کوئری با مدل (ترجمهٔ کامل پیام + سند فرضی مشاوره)",
        detail=("ساخت کوئری‌های غنی: ترجمهٔ کامل پیام به انگلیسی، یک سند فرضی به سبک "
                "مشاورهٔ امنیتی (HyDE) و چند کوئری/کلیدواژهٔ کمکی"),
        meta={"reason": "hyde"},
        state_text="در حال بسط کوئری با مدل…",
        call="llm.expand_queries(asset, message)")
    state["model_calls"] += 1
    result: dict = {}
    error = ""
    try:
        result = yield from analyzer._run_json_stream(
            prompts.expansion_prompt(), _hyde_prompt(asset), "بسط کوئری (HyDE)", 1800)
    except Exception as exc:  # noqa: BLE001 - خطای مدل مانع ادامه نیست
        error = str(exc)
    if not isinstance(result, dict):
        result = {}
    yield from common.end_step(
        tr, entry,
        result=(f"خطا: {error}" if error else
                f"ترجمه: {'بله' if result.get('translated_message') else 'خیر'} | "
                f"سند فرضی: {'بله' if result.get('hypothetical_advisory') else 'خیر'} | "
                f"کوئری‌های مدل: {len(result.get('search_queries') or [])}"),
        meta={"error": error, "translated": bool(result.get("translated_message")),
              "hypothetical": bool(result.get("hypothetical_advisory")),
              "queries": list(result.get("search_queries") or [])},
        emit_state=False)
    return result


def _expand_queries(state: dict, tr: common.Trace, *, limit: int):
    """بسط کوئری + جستجوی تکمیلی و افزودن کاندیداهای جدید.

    کوئری‌ها از سه منبع ساخته می‌شوند: (۱) ترجمهٔ کامل پیام کاربر به انگلیسی،
    (۲) سند فرضی به سبک مشاوره (HyDE) و کوئری‌های کمکی مدل، (۳) ترکیب «نام
    استاندارد محصول + نسخه + عبارت آسیب‌پذیری». سپس از نتایج تازه، کاندیداهای
    مرتبط برداشته می‌شود: با نسخهٔ معلوم فقط موارد «در بازه» (انتخاب نوبتی بین
    کوئری‌ها) و بدون نسخه چند مورد اول هر کوئری از سند فرضی/کوئری‌های مدل.
    """
    asset = state.get("asset") or {}
    hits = list(state.get("hits") or [])
    # با force_expansion (مثلاً وقتی نسخه برای اولین بار معلوم شد) کوئری‌های واژگانی
    # هم اجرا می‌شوند تا CVEهای همان بازه که با کوئری عمومی نیامده‌اند پوشش داده شوند.
    if not state.get("force_expansion") and not _needs_expansion(asset, hits):
        return
    base = _expansion_base(asset)
    hyde = yield from _generate_hyde(state, tr, asset)
    version_known = bool(str(asset.get("version") or "").strip())
    seen_lower = {str(q).strip().lower() for q in (state.get("queries_run") or [])}

    def _collect(candidates: list[str], cap: int) -> list[str]:
        out_queries: list[str] = []
        for candidate in candidates:
            text = " ".join(str(candidate or "").split())
            if not text or text.lower() in seen_lower:
                continue
            seen_lower.add(text.lower())
            out_queries.append(text)
            if len(out_queries) >= cap:
                break
        return out_queries

    hyde_queries = _collect(
        [hyde.get("hypothetical_advisory"), hyde.get("translated_message"),
         *(hyde.get("search_queries") or [])],
        policy.EXPANSION_MAX_HYDE_QUERIES)
    phrase_queries = _collect(
        [f"{base} {term}" for term in policy.VULN_CLASS_TERMS[:policy.EXPANSION_MAX_QUERIES]],
        policy.EXPANSION_MAX_QUERIES) if base else []
    queries = (hyde_queries + phrase_queries) if version_known else hyde_queries
    if not queries:
        return
    entry = yield from common.begin_step(
        tr, "kb_search", f"جستجوی تکمیلی با کوئری‌های بسط‌یافته: {base or asset.get('product')}",
        detail=(f"{len(queries)} کوئری تکمیلی (HyDE: {len(hyde_queries)} | واژگانی: {len(phrase_queries)})"),
        meta={"reason": "expansion", "base": base, "queries": queries},
        state_text=f"در حال جستجوی تکمیلی ({len(queries)} کوئری) …",
        call=f'kb_search.expand(queries={len(queries)}, limit={limit})')
    known = {hit.cve_id.upper() for hit in hits}
    added: list = []
    per_query: list[list] = []
    for query in queries:
        try:
            found = analyzer._unique_hits(search.search_cves(query, limit=limit, asset=asset))
        except Exception:  # noqa: BLE001 - خطای جستجو مانع ادامه نیست
            found = []
        if query not in state["queries_run"]:
            state["queries_run"].append(query)
        if version_known:
            fresh = [hit for hit in found
                     if hit.cve_id.upper() not in known
                     and _verdict(asset, hit) == "in_range"]
            per_query.append(fresh[:policy.EXPANSION_PER_QUERY])
        else:
            fresh = [hit for hit in found if hit.cve_id.upper() not in known]
            for hit in fresh[:policy.EXPANSION_DEEP_SLICE]:
                if len(added) >= policy.EXPANSION_MAX_ADDED_UNKNOWN:
                    break
                known.add(hit.cve_id.upper())
                added.append(hit)
    if version_known:
        # انتخاب نوبتی (round-robin): اول بهترین کاندیدای همه‌ی کوئری‌ها، بعد دومین‌ها و ...
        index = 0
        while len(added) < policy.EXPANSION_MAX_ADDED and any(
                len(bucket) > index for bucket in per_query):
            for bucket in per_query:
                if index >= len(bucket):
                    continue
                hit = bucket[index]
                if hit.cve_id.upper() in known:
                    continue
                if len(added) >= policy.EXPANSION_MAX_ADDED:
                    break
                known.add(hit.cve_id.upper())
                added.append(hit)
            index += 1
    if added:
        state["hits"].extend(added)
        state["hits_by_cve"] = {hit.cve_id.upper(): hit for hit in state["hits"]}
        yield {"type": "hits_added", "value": [analyzer._hit_as_dict(hit)
                                               for hit in added]}
    yield from common.end_step(
        tr, entry,
        result=(f"{len(added)} CVE جدید از {len(queries)} کوئری تکمیلی اضافه شد "
                f"(مجموع کاندیداها: {len(state['hits'])})"),
        meta={"queries": queries, "added": [hit.cve_id for hit in added]},
        emit_state=False)


def run(state: dict, tr: common.Trace, query: str, *, reason: str,
        initial: bool = False):
    """ابزار جستجوی هیبریدی: کوئری می‌زند و کاندیدها را (بدون تکرار) اضافه می‌کند."""
    progress = {"done": len(state["decisions"]), "total": len(state["hits"])}
    limit = int(state.get("search_limit") or config.SEARCH_LIMIT)
    limit = max(1, min(limit, 100))
    entry = yield from common.begin_step(
        tr, "kb_search", f"کوئری زدن در پایگاه دانش: {query}",
        detail=f"جستجوی هیبریدی (dense + sparse) | دلیل: {reason}",
        meta={"query": query, "reason": reason},
        state_text=f"در حال کوئری زدن: {query} …", progress=progress,
        call=f'search.search_cves(query="{query}", limit={limit})')
    yield {"type": "status", "value": f"جستجوی هیبریدی در پایگاه دانش: {query}"}
    error = ""
    try:
        found = analyzer._unique_hits(search.search_cves(
            query, limit=limit, asset=state["asset"]))
    except Exception as exc:  # noqa: BLE001 - خطای جستجو مانع ادامه نیست
        found = []
        error = str(exc)
    existing_ids = {hit.cve_id.upper() for hit in state["hits"]}
    added = [hit for hit in found if hit.cve_id.upper() not in existing_ids]
    if initial:
        if state.get("mode") == "followup" and state["hits"]:
            # جستجوی دوباره در دور بعد: کاندیداهای قبلی حفظ و نتایج تازه اضافه می‌شود
            state["hits"].extend(added)
            state["hits_by_cve"] = {hit.cve_id.upper(): hit for hit in state["hits"]}
            if added:
                yield {"type": "hits_added", "value": [analyzer._hit_as_dict(hit)
                                                      for hit in added]}
        else:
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
        yield from common.end_step(tr, entry, status="error",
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
    yield from common.end_step(
        tr, entry, result=result,
        meta={"found": len(found), "added": len(added), "total": len(state["hits"])},
        emit_state=False)
    if initial and not error and not state.get("expansion_done"):
        state["expansion_done"] = True
        yield from _expand_queries(state, tr, limit=limit)
