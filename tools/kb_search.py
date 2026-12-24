"""ابزار kb_search: جستجوی هیبریدی در پایگاه دانش (Qdrant) و افزودن کاندیدهای جدید."""
from __future__ import annotations

from agent import analyzer, config, search, version_hint

from . import common, policy


def _verdict(asset: dict, hit) -> str:
    """حکم قطعی نسخه‌ی یک CVE برای دارایی (برای اولویت‌بندی کاندیدای گسترش)."""
    return version_hint.compare(asset or {}, analyzer._hit_for_compare(hit)).verdict


def _needs_expansion(asset: dict, hits: list) -> bool:
    """آیا جستجوی اولیه کاندیدای «در بازه» کافی نداشته است؟

    شرط‌ها: محصول و نسخه معلوم باشند، کاربر خودش CVE مشخص نداده باشد، تعداد
    CVEهای «در بازه» کمتر از آستانه باشد و بیشتر نتایج اولیه «خارج از بازه»
    باشند (یعنی جستجو CVEهای این محصول را آورده ولی مورد در بازه را پیدا نکرده).
    """
    if not str((asset or {}).get("product") or "").strip():
        return False
    if not str((asset or {}).get("version") or "").strip():
        # بدون نسخه نمی‌توان کاندیداها را با حکم نسخه فیلتر کرد؛ گسترش فقط شلوغی می‌آورد
        return False
    if (asset or {}).get("cve_ids"):
        return False
    if not hits:
        return False
    verdicts = [_verdict(asset, hit) for hit in hits]
    in_range = sum(1 for verdict in verdicts if verdict == "in_range")
    if in_range >= policy.EXPANSION_MIN_IN_RANGE:
        return False
    out_of_range = sum(1 for verdict in verdicts if verdict == "out_of_range")
    return (out_of_range / len(verdicts)) >= policy.EXPANSION_MIN_OUT_OF_RANGE_SHARE


def _expand_queries(state: dict, tr: common.Trace, *, limit: int):
    """جستجوی تکمیلی با کلاس‌های عمومی آسیب‌پذیری + افزودن کاندیداهای جدید.

    فقط وقتی اجرا می‌شود که جستجوی اولیه (محصول + نسخه) کاندیدای «در بازه» کافی
    نداشته باشد. کوئری‌ها از ترکیب «محصول [نسخه] + نام کلاس آسیب‌پذیری» ساخته
    می‌شوند تا CVEهایی که فقط با توصیف/نوع آسیب‌پذیری بازیابی می‌شوند را از دست
    ندهیم. از هر کوئری فقط چند کاندیدای تازه با حکم غیرقاطع (در بازه/نامشخص)
    برداشته می‌شود تا حجم بررسی بالا نرود.
    """
    asset = state.get("asset") or {}
    hits = list(state.get("hits") or [])
    if not _needs_expansion(asset, hits):
        return
    base = " ".join(str(part).strip()
                    for part in (asset.get("product"), asset.get("version")) if str(part or "").strip())
    if not base:
        return
    terms = policy.VULN_CLASS_TERMS[:policy.EXPANSION_MAX_QUERIES]
    entry = yield from common.begin_step(
        tr, "kb_search", f"جستجوی تکمیلی برای یافتن کاندیدای در بازه: {base}",
        detail=("جستجوی اولیه کاندیدای «در بازه» کافی نداشت؛ جستجوی تکمیلی با کلاس‌های "
                f"عمومی آسیب‌پذیری ({len(terms)} کلاس) به همان کوئری افزوده می‌شود."),
        meta={"reason": "expansion", "base": base, "terms": list(terms)},
        state_text=f"در حال جستجوی تکمیلی برای {base} …",
        call=f'kb_search.expand(base="{base}", terms={len(terms)}, limit={limit})')
    known = {hit.cve_id.upper() for hit in hits}
    added: list = []
    queries: list[str] = []
    for term in terms:
        if len(added) >= policy.EXPANSION_MAX_ADDED:
            break
        query = f"{base} {term}"
        queries.append(query)
        try:
            found = analyzer._unique_hits(search.search_cves(query, limit=limit, asset=asset))
        except Exception:  # noqa: BLE001 - خطای جستجو مانع ادامه نیست
            found = []
        if query not in state["queries_run"]:
            state["queries_run"].append(query)
        # فقط کاندیداهای تازه‌ای که نسخه‌ی دارایی واقعاً در بازه‌شان است (حکم قطعی)
        for hit in found:
            if len(added) >= policy.EXPANSION_MAX_ADDED:
                break
            if hit.cve_id.upper() in known:
                continue
            if _verdict(asset, hit) != "in_range":
                continue
            known.add(hit.cve_id.upper())
            added.append(hit)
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
