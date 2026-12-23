"""ابزار add_cve: افزودن CVE ارجاع‌شده در توضیحات یک CVE به فهرست بررسی."""
from __future__ import annotations

from agent import analyzer, search

from . import common


def run(state: dict, tr: common.Trace):
    """CVE بعدی صف ارجاع‌ها را از پایگاه دانش می‌خواند و به فهرست اضافه می‌کند.

    مدل در خروجی بررسی دسته‌ای/بازبینی، CVEهای ارجاع‌شده در متن رکورد را در
    فیلد `add_cves` اعلام می‌کند؛ این ابزار آن‌ها را یکی‌یکی از Qdrant می‌آورد،
    در فهرست کاندیدها قرار می‌دهد و رویداد `hits_added` را برای UI می‌فرستد تا
    در دسته‌ی بعدی analyze_batch بررسی شوند.
    """
    queue = state.setdefault("pending_add_cves", [])
    if not queue:
        return
    item = queue.pop(0)
    if not isinstance(item, dict):
        return
    cve_id = str(item.get("cve_id") or "").strip().upper()
    referenced_by = str(item.get("referenced_by") or "").strip().upper()
    evidence = " ".join(str(item.get("evidence") or "").split())
    if not cve_id:
        return

    detail_parts: list[str] = []
    if referenced_by:
        detail_parts.append(f"ارجاع از {referenced_by}")
    if evidence:
        detail_parts.append(f"شاهد: {evidence[:160]}")
    entry = yield from common.begin_step(
        tr, "add_cve", f"افزودن CVE ارجاع‌شده به فهرست: {cve_id}",
        detail=" | ".join(detail_parts),
        meta={"cve": cve_id, "referenced_by": referenced_by},
        state_text=f"در حال افزودن CVE ارجاع‌شده: {cve_id} …",
        cve=[cve_id],
        call=(f'kb.get_cve(cve="{cve_id}"'
              + (f', referenced_by="{referenced_by}"' if referenced_by else "") + ")"))

    existing = {hit.cve_id.upper() for hit in (state.get("hits") or [])}
    if cve_id in existing:
        yield from common.end_step(
            tr, entry,
            result=f"{cve_id} از قبل در فهرست بود؛ دوباره اضافه نشد.",
            meta={"added": False, "reason": "already_in_list"},
            emit_state=False)
        return

    added = state.setdefault("added_cves", [])
    max_added = int(state.get("max_added_cves") or 15)
    if len(added) >= max_added:
        yield from common.end_step(
            tr, entry,
            result=f"سقف افزودن CVE ارجاع‌شده ({max_added}) پر شده؛ {cve_id} اضافه نشد.",
            meta={"added": False, "reason": "cap_reached"},
            emit_state=False)
        return

    hit = None
    error = ""
    try:
        hit = search.get_cve(cve_id, asset=state.get("asset"))
    except Exception as exc:  # noqa: BLE001 - خطای پایگاه دانش مانع ادامه نیست
        error = str(exc)
    if hit is None:
        yield from common.end_step(
            tr, entry,
            status="error" if error else "done",
            result=(f"خطای خواندن {cve_id} از پایگاه دانش: {error}" if error
                    else f"{cve_id} در پایگاه دانش پیدا نشد؛ اضافه نشد."),
            meta=({"error": error} if error else {"added": False, "reason": "not_in_kb"}),
            emit_state=False)
        return

    hit.referenced_by = referenced_by
    hit.reference_evidence = evidence[:300]
    state.setdefault("hits", []).append(hit)
    state.setdefault("hits_by_cve", {})[cve_id] = hit
    added.append({
        "cve_id": cve_id,
        "referenced_by": referenced_by,
        "evidence": evidence[:300],
        "sources": len(hit.sources or []),
    })
    state["finalized"] = False
    yield {"type": "hits_added", "value": [analyzer._hit_as_dict(hit)]}
    source_n = len(hit.sources or [])
    yield from common.end_step(
        tr, entry,
        result=(f"{cve_id} اضافه شد ({source_n} منبع"
                + (f"؛ ارجاع از {referenced_by}" if referenced_by else "")
                + ") — در نوبت بررسی قرار گرفت"),
        meta={"added": True, "sources": source_n, "total": len(state.get("hits") or [])},
        emit_state=False)
