"""ابزار investigate_conflicts: دسته‌بندی تناقض منابع یک CVE، انتخاب منبع مبنا و ثبت نتیجه."""
from __future__ import annotations

from agent import analyzer

from . import common

FIELD_LABELS = common.FIELD_LABELS


def conflict_field(item: dict) -> str:
    """دسته یک تناقض (cvss/severity/cwe/version_range/other)."""
    field = str(item.get("field") or "").strip().lower()
    if field:
        return field
    category = analyzer._conflict_category(item)
    return category if category in FIELD_LABELS else "other"


def review_conflicts(cve_id: str, decision: dict, hit) -> dict:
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
        field = conflict_field(item)
        if field not in fields:
            fields.append(field)
        for name in (item.get("between") or []):
            name = str(name).strip()
            if name and name not in sources:
                sources.append(name)
        values = item.get("values") if isinstance(item.get("values"), dict) else {}
        chosen = values.get(basis) if basis else None
        between = "، ".join(str(name) for name in (item.get("between") or []))
        label = FIELD_LABELS.get(field, field)
        if field == "cvss" and chosen is not None:
            note = f"{label} مبنا {chosen} از {basis} است؛ اختلاف بین {between} ثبت شد."
        elif field == "severity" and chosen is not None:
            note = f"{label} مبنا «{chosen}» از {basis} است؛ اختلاف بین {between} ثبت شد."
        elif field == "version_range":
            explanation = str(item.get("explanation") or "").strip()
            if "نقل‌قول" in explanation or "استخراج" in explanation:
                note = f"{label}: {explanation}"
            else:
                note = (f"{label}: منبع مبنا ({basis or 'نامشخص'}) مبنا قرار گرفت و حکم آن "
                        f"برای تصمیم اعمال شد؛ نظر منابع بین {between} متفاوت بود.")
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
        "field_labels": [FIELD_LABELS.get(field, field) for field in fields],
        "sources": sources,
        "count": len(conflicts),
        "summary": " ".join(notes)[:900],
        "conflicts": [{
            "about": str(item.get("about") or "").strip(),
            "between": [str(name) for name in (item.get("between") or [])],
            "field": conflict_field(item),
            "explanation": str(item.get("explanation") or "").strip(),
        } for item in conflicts],
    }


def run(state: dict, tr: common.Trace, cve_id: str):
    """ابزار بررسی تناقض منابع برای یک CVE: دسته‌بندی، مبنای تحلیل و نتیجه."""
    decision = state["decisions"].get(cve_id) or {}
    hit = state["hits_by_cve"].get(cve_id)
    conflicts = [item for item in (decision.get("conflicts") or [])
                 if isinstance(item, dict)]
    field_labels: list[str] = []
    for item in conflicts:
        label = FIELD_LABELS.get(conflict_field(item), "سایر")
        if label not in field_labels:
            field_labels.append(label)
    detail = "؛ ".join(
        f"{str(item.get('about') or '').strip()}: "
        f"{str(item.get('explanation') or '').strip()}"
        for item in conflicts[:2])[:500]
    entry = yield from common.begin_step(
        tr, "investigate_conflicts",
        f"بررسی تناقض منابع: {cve_id} ({'، '.join(field_labels) or 'تناقض'})",
        detail=detail,
        meta={"cve": cve_id, "fields": field_labels},
        state_text=f"در حال بررسی تناقض منابع برای {cve_id} …",
        cve=[cve_id],
        call=(f'conflicts.review(cve="{cve_id}", basis="'
              f'{decision.get("basis_source") or ""}", conflicts={len(conflicts)})'))
    review = review_conflicts(cve_id, decision, hit)
    state["conflicts_reviewed"].add(cve_id)
    state["conflict_reviews"].append(review)
    decision["conflict_review"] = review["summary"]
    yield from common.end_step(
        tr, entry,
        result=review["summary"] or "تناقض منابع ثبت شد.",
        meta={"basis_source": review["basis_source"],
              "sources": review["sources"],
              "conflict_count": review["count"]},
        emit_state=False)
