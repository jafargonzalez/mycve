"""نگهداری وضعیت یک نشست تحلیل (چنددوره‌ای) در حافظه پردازش.

دور اول: جستجو و تحلیل کامل CVEها.
دورهای بعد: همان CVEها نگه داشته می‌شوند و فقط موارد «نامشخص» بازبینی می‌شوند.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class AnalysisSession:
    """وضعیت یک نشست: دارایی، CVEهای اولیه، تصمیم‌ها و نتیجه بیس‌لاین."""

    session_id: str
    asset: dict
    hits: list            # list[search.CveHit] از دور اول
    decisions: dict[str, dict]  # cve_id -> decision
    baseline: dict
    round_no: int = 1
    last_answer: str = ""
    history: list[str] = field(default_factory=list)


# نشست‌ها در حافظه پردازش (تک‌کاربره، مطابق دامنه چالش)
_SESSIONS: dict[str, AnalysisSession] = {}


def get(session_id: str | None) -> AnalysisSession | None:
    """گرفتن نشست بر اساس شناسه؛ در صورت نبودن None."""
    if not session_id:
        return None
    return _SESSIONS.get(session_id)


def save(session: AnalysisSession) -> AnalysisSession:
    """ذخیره/به‌روزرسانی نشست در حافظه."""
    _SESSIONS[session.session_id] = session
    return session


def reset(session_id: str | None) -> bool:
    """حذف یک نشست (شروع تحلیل جدید)."""
    if not session_id:
        return False
    return _SESSIONS.pop(session_id, None) is not None
