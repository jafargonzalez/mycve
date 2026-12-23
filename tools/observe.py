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


def _apply_observation_versions(asset: dict, observation: str) -> None:
    """نسخه‌ی باینری در حال اجرا (بنر) و بسته‌ی نصب‌شده (dpkg) را از مشاهده به‌روز کن.

    بنر نسخه‌ی پروسه‌ی در حال اجرا را می‌گوید و dpkg نسخه‌ی روی دیسک؛ این دو
    می‌توانند با هم نخوانند (بسته وصله شده ولی سرویس ری‌استارت نشده).
    """
    if not asset:
        return
    text = str(observation or "")
    banner = _BANNER_VERSION_RE.search(text)
    if banner:
        asset["version"] = asset.get("version") or banner.group(1)
        asset["running_package_version"] = f"{banner.group(1)}-{banner.group(2)}"
    pkg = _PKG_INSTALLED_RE.search(text)
    if pkg:
        asset["package_version"] = pkg.group(1)


def upgrade_asset_evidence(asset: dict, observation: str) -> dict:
    """اگر مشاهده جدید نسخه را از منبع معتبر (System Information/بسته) یا بنر سرویس تأیید کند،
    کیفیت شاهد نسخه را «قوی» می‌کند و نسخه‌های در حال اجرا/نصب‌شده را به‌روز می‌کند.
    """
    _apply_observation_versions(asset, observation)
    evidence, hint = query_builder.detect_version_evidence(observation)
    if evidence == "strong" and asset:
        asset["version_evidence"] = "strong"
        asset["version_evidence_hint"] = hint
        asset["version_confirmed_by"] = str(observation or "")[:200]
    return asset


def select_scope(decisions: dict, observation: str) -> tuple[list[str], list[str], list[str]]:
    """دامنه بازبینی: CVEهای ذکرشده در مشاهده، و در نبود آن همه CVEهای نامشخص.

    خروجی: (scope, mentioned, unknown_ids)
    """
    unknown_ids = sorted(
        cve_id for cve_id, decision in decisions.items()
        if str(decision.get("decision") or "") == "unknown")
    mentioned = sorted({
        match.upper() for match in CVE_ID_RE.findall(observation or "")
        if match.upper() in decisions})
    return (mentioned or unknown_ids), mentioned, unknown_ids


def run(state: dict, tr: common.Trace, *, existing: session.AnalysisSession,
        observation: str, decisions: dict, hits_by_cve: dict, round_no: int):
    """ابزار تحلیل مشاهده جدید: انتخاب دامنه از روی داده و بازبینی CVEها با مدل."""
    scope, mentioned, unknown_ids = select_scope(decisions, observation)

    # ابزار تحلیل مشاهده: انتخاب دامنه بازبینی از روی داده
    entry = yield from common.begin_step(
        tr, "observe", "تحلیل مشاهده جدید کاربر",
        detail=observation[:300],
        state_text=f"در حال تحلیل مشاهده جدید (دور {round_no})…",
        call=(f"observe.select(round={round_no}, "
              f"mentioned={len(mentioned)}, unknown={len(unknown_ids)})"))
    if mentioned:
        reason = (f"مشاهده به {len(mentioned)} CVE مشخص اشاره دارد؛ همان‌ها "
                  f"(از {len(decisions)} مورد) بازبینی می‌شوند.")
    elif unknown_ids:
        reason = (f"{len(unknown_ids)} CVE نامشخص از {len(decisions)} مورد برای "
                  "بازبینی انتخاب شد.")
    else:
        reason = "همه CVEها قبلاً تعیین وضعیت شده‌اند؛ موردی برای بازبینی نیست."
    yield from common.end_step(tr, entry, result=reason,
                               meta={"scope": scope, "mentioned": mentioned},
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
                existing, observation, batch_ids, hits_by_cve)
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
