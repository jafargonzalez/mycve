"""ابزار kb_search: جستجوی هیبریدی در پایگاه دانش (Qdrant) و افزودن کاندیدهای جدید."""
from __future__ import annotations

from agent import analyzer, config, search

from . import common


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
