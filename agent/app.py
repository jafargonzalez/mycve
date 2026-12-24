"""وب‌اپ ساده: فرم پیام کاربر + نمایش پاسخ مدل و وضعیت هر CVE."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from . import analyzer

# مسیر فایل صفحه وب
_WEB_PAGE = Path(__file__).resolve().parent / "web" / "index.html"

app = FastAPI(title="CVE Agent")


class ChatRequest(BaseModel):
    """بدنه درخواست تحلیل: متن پیام کاربر + شناسه نشست + تعداد CVE اولیه (اختیاری)."""

    message: str
    session_id: str | None = None
    search_limit: int | None = None


@app.get("/")
def index() -> FileResponse:
    """نمایش صفحه ساده UI بدون کش مرورگر تا تغییرات همیشه تازه دیده شوند."""
    return FileResponse(
        _WEB_PAGE,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
        },
    )


@app.post("/api/analyze")
def analyze(request: ChatRequest) -> dict:
    """اجرای خط لوله تحلیل روی پیام کاربر (بدون استریم)."""
    return analyzer.analyze_user_message(
        request.message, request.session_id, search_limit=request.search_limit)


@app.post("/api/analyze/stream")
def analyze_stream(request: ChatRequest) -> StreamingResponse:
    """اجرای تحلیل با استریم رویدادها به صورت SSE."""
    def event_stream():
        try:
            for event in analyzer.stream_analysis(
                    request.message, request.session_id,
                    search_limit=request.search_limit):
                yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
        except Exception as exc:  # noqa: BLE001 - خطا را به UI منتقل می‌کنیم
            error_event = {"type": "error", "value": str(exc)}
            yield f"data: {json.dumps(error_event, ensure_ascii=False)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream")
