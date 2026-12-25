r"""تست‌های واحد برای نقاطی که خطایشان «بی‌صدا» است (بند ۱۱.۸ شرح چالش):

1. دامنهٔ بازبینی در دورهای بعد: هر دور باید همهٔ CVEها (حتی تأییدشده/ردشده)
   دوباره ارزیابی شوند، وگرنه شاهد جدید بی‌اثر می‌ماند.
2. تشخیص تناقض مشاهدهٔ جدید با تاریخچه، و تفکیک نسخهٔ بنر (در حال اجرا) از
   نسخهٔ بستهٔ نصب‌شده (dpkg).
3. به‌روزرسانی وضعیت پیش‌نیازها از روی مشاهده و قاعدهٔ «پیش‌نیاز نامشخص یعنی
   تحلیل تمام نشده».
4. قاعدهٔ پیشوند بازهٔ نسخه (مثل «13.1-49.15» در برابر بازه‌ای که انتهایش «49.15»
   است) که مقایسهٔ لفظی نسخه را اشتباه می‌کرد.

Run:  .\.venv\Scripts\python.exe -m pytest tests -q
"""
from __future__ import annotations

from agent import analyzer, version_hint
from tools import observe


# ------------------------------------------------------------------ دامنهٔ بازبینی
class TestReviewScope:
    def _decisions(self) -> dict:
        return {
            "CVE-2021-41773": {"decision": "confirmed"},
            "CVE-2021-42013": {"decision": "ruled_out"},
            "CVE-2022-0001": {"decision": "unknown"},
        }

    def test_scope_is_every_cve_in_every_round(self):
        scope, mentioned, unknown = observe.select_scope(
            self._decisions(), "ماژول cgid بارگذاری شده")
        # هیچ CVEای از بازبینی جا نمی‌ماند (حتی تأییدشده و ردشده)
        assert scope == sorted(self._decisions())
        assert unknown == ["CVE-2022-0001"]
        assert mentioned == []

    def test_mentioned_cve_is_reported(self):
        _, mentioned, _ = observe.select_scope(
            self._decisions(), "خروجی نشان داد CVE-2021-42013 روی این سرور صدق می‌کند")
        assert mentioned == ["CVE-2021-42013"]

    def test_review_all_flag_does_not_narrow_scope(self):
        scope, _, _ = observe.select_scope(self._decisions(), "", review_all=False)
        assert scope == sorted(self._decisions())


# ------------------------------------------------------------------ تناقض
class TestContradiction:
    def test_active_vs_inactive_is_a_contradiction(self):
        history = ["ماژول cgid فعال است و بارگذاری شده"]
        assert observe.observation_conflicts_with_history(
            history, "ماژول cgid غیرفعال است")

    def test_same_polarity_is_not_a_contradiction(self):
        history = ["ماژول cgid فعال است"]
        assert not observe.observation_conflicts_with_history(
            history, "ماژول cgid هم فعال است")

    def test_different_topic_is_not_a_contradiction(self):
        history = ["دایرکتوری /icons محافظت نشده است"]
        assert not observe.observation_conflicts_with_history(
            history, "ماژول cgid غیرفعال است")

    def test_negation_is_not_mistaken_for_affirmation(self):
        assert "neg" in observe._polarity("ماژول cgid غیرفعال است")
        assert "pos" not in observe._polarity("ماژول cgid غیرفعال است")


# --------------------------------------------------- نسخهٔ بنر و نسخهٔ بسته
class TestAssetVersionUpdates:
    def test_banner_and_package_are_kept_apart(self):
        asset = {"version": "8.9p1"}
        observe._apply_observation_versions(
            asset,
            "بسته: 1:8.9p1-3ubuntu0.10 — ولی بنر سرویس هنوز "
            "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6 را نشان می‌دهد")
        assert asset["package_version"] == "1:8.9p1-3ubuntu0.10"
        assert asset["running_package_version"] == "8.9p1-3ubuntu0.6"

    def test_plain_version_sentence_updates_version(self):
        asset = {"version": ""}
        observe._apply_observation_versions(asset, "نسخه‌ی ثبت‌شده برابر 7.10.2 است")
        assert asset["version"] == "7.10.2"

    def test_no_version_in_text_leaves_asset_untouched(self):
        asset = {"version": "2.4.49"}
        observe._apply_observation_versions(
            asset, "داخل <Directory /> عبارت Require all denied هست")
        assert asset["version"] == "2.4.49"


# --------------------------------------------- وضعیت پیش‌نیاز از روی مشاهده
def _decision_with(preconditions: list[dict], decision: str = "unknown") -> dict:
    return {"cve": "CVE-2021-41773", "decision": decision,
            "preconditions": preconditions}


class TestPreconditionStatusUpdates:
    def test_loaded_cgi_module_marks_cgi_preconditions_satisfied(self):
        decisions = [_decision_with([
            {"text": "ماژول CGI فعال است", "status": "unknown", "evidence": []},
            {"text": "پوشه‌های بیرون ریشه محافظت نشده‌اند", "status": "unknown",
             "evidence": []},
        ])]
        analyzer.apply_observation_rules(decisions, "ماژول cgid بارگذاری شده است")
        by_text = {p["text"]: p for p in decisions[0]["preconditions"]}
        assert by_text["ماژول CGI فعال است"]["status"] == "satisfied"
        assert by_text["ماژول CGI فعال است"]["evidence"]
        # پیش‌نیاز نامرتبط دست‌نخورده می‌ماند
        other = by_text["پوشه‌های بیرون ریشه محافظت نشده‌اند"]
        assert other["status"] == "unknown" and other["evidence"] == []

    def test_rule_does_not_change_the_decision_itself(self):
        decisions = [_decision_with(
            [{"text": "ماژول CGI فعال است", "status": "unknown", "evidence": []}],
            decision="ruled_out")]
        analyzer.apply_observation_rules(decisions, "cgid_module")
        assert decisions[0]["decision"] == "ruled_out"

    def test_observation_without_cgi_does_nothing(self):
        decisions = [_decision_with([
            {"text": "ماژول CGI فعال است", "status": "unknown", "evidence": []}])]
        analyzer.apply_observation_rules(
            decisions, "در System Information نسخه 7.10.2 ثبت شده")
        assert decisions[0]["preconditions"][0]["status"] == "unknown"

    def test_existing_evidence_is_preserved(self):
        decisions = [_decision_with([
            {"text": "ماژول cgid فعال", "status": "unknown", "evidence": ["o1"]}])]
        analyzer.apply_observation_rules(decisions, "ماژول cgid فعال است")
        evidence = decisions[0]["preconditions"][0]["evidence"]
        assert evidence[0] == "o1"
        assert len(evidence) == 2

    def test_unknown_precondition_keeps_analysis_in_progress(self):
        results = [_decision_with(
            [{"text": "ماژول CGI فعال است", "status": "unknown", "evidence": []}],
            decision="confirmed")]
        assert analyzer._has_unknown_precondition(results) is True

    def test_satisfied_and_ruled_out_only_is_finished(self):
        results = [
            _decision_with([{"text": "نسخه در بازه", "status": "satisfied"}],
                           decision="confirmed"),
            _decision_with([{"text": "پیکربندی", "status": "refuted"}],
                           decision="ruled_out"),
        ]
        assert analyzer._has_unknown_precondition(results) is False


# --------------------------------------------- پیشوند بازهٔ نسخه
class TestVersionRangePrefix:
    def test_end_without_line_prefix_uses_start_prefix(self):
        assert version_hint._inherit_range_prefix("13.1", "49.15", "13.1-49.15") == (
            "13.1", "13.1-49.15")

    def test_start_without_line_prefix_uses_end_prefix(self):
        assert version_hint._inherit_range_prefix("48.47", "13.1-49.15", "13.1-48.47") == (
            "13.1-48.47", "13.1-49.15")

    def test_plain_ranges_are_untouched(self):
        assert version_hint._inherit_range_prefix("7.5.0", "7.11.6", "7.10.2") == (
            "7.5.0", "7.11.6")

    def test_prefixed_version_matches_other_build_line(self):
        item = {"version_start": "13.1", "version_end": "49.15"}
        assert version_hint._contains(item, "13.1-48.47") is True

    def test_prefixed_version_outside_other_line(self):
        item = {"version_start": "13.0", "version_end": "92.19"}
        assert version_hint._contains(item, "13.1-49.15") is False
