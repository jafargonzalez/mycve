"""ابزار extract_asset: تحلیل ورودی کاربر و تشخیص محصول/نسخه با مدل (+ تکمیل از تشخیص قطعی)."""
from __future__ import annotations

from agent import analyzer, prompts, query_builder

from . import common


def run(state: dict, tr: common.Trace, user_message: str):
    """ابزار تحلیل ورودی: تشخیص محصول/نسخه با مدل + تکمیل از تشخیص قطعی."""
    yield {"type": "status", "value": "تحلیل اولیه ورودی..."}
    entry = yield from common.begin_step(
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
    # فیلدهای تشخیص قطعی (بسته/کدنام توزیع) برای حکم backport توزیع لازم‌اند
    for key in ("package_version", "running_package_version", "os_codename",
                "os_name", "product_key"):
        if not asset.get(key) and detected.get(key):
            asset[key] = detected[key]
    if not asset.get("search_query"):
        parts = [asset.get("product"), asset.get("version"),
                 *(asset.get("keywords") or [])]
        asset["search_query"] = " ".join(str(p) for p in parts if p) or user_message
    state["asset"] = asset
    yield {"type": "asset", "value": asset}
    if error:
        yield from common.end_step(
            tr, entry, status="error",
            result=f"خطای مدل: {error}؛ از تشخیص قطعی/متن خام استفاده شد",
            meta={"error": error}, emit_state=False)
        return
    yield from common.end_step(
        tr, entry,
        result=(f"محصول: {asset.get('product') or 'نامشخص'} | "
                f"نسخه: {asset.get('version') or 'نامشخص'} | "
                f"توزیع: {asset.get('distro') or 'نامشخص'} | "
                f"کوئری: {asset.get('search_query') or '—'}"),
        meta={"search_query": asset.get("search_query")},
        emit_state=False)
