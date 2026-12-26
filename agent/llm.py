"""فراخوانی ساده مدل زبانی و استخراج JSON از پاسخ آن."""
from __future__ import annotations

import json
import re
import time

import requests

from . import config

# آدرس کامل endpoint چت
_CHAT_ENDPOINT = f"{config.LLM_BASE_URL}/chat/completions"

# الگوی بلوک کد ```json ... ``` در پاسخ مدل
_JSON_BLOCK = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL)

# تلاش مجدد برای خطاهای گذرای شبکه/درگاه (429/5xx/قطع اتصال) پیش از صرف‌نظر از مدل
_TRANSPORT_RETRIES = 3
_TRANSPORT_BACKOFF = (2, 6, 12)


def ask_llm(system_prompt: str, user_prompt: str, max_tokens: int = 3000) -> str:
    """ارسال پیام سیستمی و کاربر به مدل و برگرداندن متن پاسخ."""
    response = requests.post(
        _CHAT_ENDPOINT,
        headers={
            "Authorization": f"Bearer {config.LLM_API_KEY}",
            "Content-Type": "application/json",
        },
        json={
            "model": config.LLM_MODEL,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0,
            "max_tokens": max_tokens,
            # خاموش کردن فکر کردن مدل برای پاسخ سریع‌تر و جلوگیری از قطع‌شدن JSON
            "chat_template_kwargs": {"enable_thinking": False},
        },
        timeout=120,
    )
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"] or ""


def stream_llm(system_prompt: str, user_prompt: str, max_tokens: int = 3000):
    """درخواست استریم به مدل؛ برای هر تکه (نوع، متن) برمی‌گرداند.

    نوع می‌تواند "reasoning" (فکر مدل) یا "content" (خروجی نهایی) باشد.
    """
    payload = {
        "model": config.LLM_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0,
        "max_tokens": max_tokens,
        "stream": True,
        # خاموش کردن فکر کردن مدل برای پاسخ سریع‌تر و جلوگیری از قطع‌شدن JSON
        "chat_template_kwargs": {"enable_thinking": False},
    }
    with requests.post(_CHAT_ENDPOINT, headers=_headers(), json=payload,
                       stream=True, timeout=180) as response:
        response.raise_for_status()
        for raw_line in response.iter_lines(decode_unicode=False):
            if not raw_line:
                continue
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line.startswith("data:"):
                continue
            data_text = line[5:].strip()
            if data_text == "[DONE]":
                break
            try:
                chunk = json.loads(data_text)
            except json.JSONDecodeError:
                continue
            choices = chunk.get("choices") or []
            if not choices:
                continue
            delta = choices[0].get("delta") or {}
            reasoning = delta.get("reasoning_content") or delta.get("reasoning")
            if reasoning:
                yield "reasoning", reasoning
            if delta.get("content"):
                yield "content", delta["content"]


def stream_llm_json(system_prompt: str, user_prompt: str, max_attempts: int = 2,
                    max_tokens: int = config.STREAM_MAX_TOKENS):
    """اجرای استریم با خروجی JSON؛ رویدادهای نوع‌دار تولید می‌کند.

    رویدادها:
      {"type": "reasoning", "value": ...}  فکر مدل
      {"type": "content", "value": ...}    متن خام مدل
      {"type": "retry"}                    تلاش مجدد به‌خاطر JSON نامعتبر
      {"type": "json", "value": dict}      نتیجه نهایی پارس‌شده
    """
    prompt = user_prompt
    last_raw_text = ""
    for attempt in range(max_attempts):
        if attempt:
            yield {"type": "retry"}
            prompt = (f"{user_prompt}\n\nپاسخ قبلی تو JSON معتبر نبود. "
                      "فقط و فقط یک شیء JSON معتبر در قالب خواسته‌شده برگردان.")
        content_parts: list[str] = []
        # خطاهای گذرای درگاه (429/5xx/قطع اتصال) نباید یک دستهٔ CVE کامل را بی‌مدل کنند؛
        # چند بار با تأخیر کوتاه دوباره درخواست می‌شود.
        transport_tries = 0
        while True:
            content_parts = []
            try:
                for kind, text in stream_llm(system_prompt, prompt, max_tokens=max_tokens):
                    if kind == "content":
                        content_parts.append(text)
                    yield {"type": kind, "value": text}
                break
            except requests.RequestException as exc:
                transport_tries += 1
                if transport_tries > _TRANSPORT_RETRIES:
                    save_last_raw(f"transport error: {exc}")
                    raise
                delay = _TRANSPORT_BACKOFF[min(transport_tries - 1,
                                                len(_TRANSPORT_BACKOFF) - 1)]
                yield {"type": "retry"}
                time.sleep(delay)
        last_raw_text = "".join(content_parts)
        try:
            parsed = parse_json_answer(last_raw_text)
        except ValueError:
            continue
        yield {"type": "json", "value": parsed}
        return

    save_last_raw(last_raw_text)
    raise ValueError("پاسخ مدل در قالب JSON معتبر نبود")


def _headers() -> dict:
    """هدرهای مشترک درخواست به مدل."""
    return {
        "Authorization": f"Bearer {config.LLM_API_KEY}",
        "Content-Type": "application/json",
    }


def ask_llm_json(system_prompt: str, user_prompt: str, max_attempts: int = 2,
                 max_tokens: int = 3000) -> dict:
    """فراخوانی مدل و گرفتن JSON معتبر؛ در صورت خطا با تذکر دوباره تلاش می‌کند."""
    prompt = user_prompt
    last_raw_text = ""
    for _ in range(max_attempts):
        last_raw_text = ask_llm(system_prompt, prompt, max_tokens=max_tokens)
        try:
            return parse_json_answer(last_raw_text)
        except json.JSONDecodeError:
            # پاسخ قبلی JSON نبود؛ به مدل تذکر می‌دهیم و دوباره می‌پرسیم
            prompt = (f"{user_prompt}\n\nپاسخ قبلی تو JSON معتبر نبود. "
                      "فقط و فقط یک شیء JSON معتبر در قالب خواسته‌شده برگردان.")
    save_last_raw(last_raw_text)
    raise ValueError("پاسخ مدل در قالب JSON معتبر نبود")


def save_last_raw(raw_text: str) -> None:
    """ذخیره خروجی خام مدل برای بررسی خطا (UTF-8 تا فارسی خراب نشود)."""
    log_path = config.PROJECT_ROOT / "data" / "agent_v2_last_raw.txt"
    log_path.write_text(raw_text, encoding="utf-8")


def parse_json_answer(text: str) -> dict:
    """استخراج شیء JSON از پاسخ مدل (با تحمل حاشیه‌های اضافه)."""
    cleaned = text.strip()

    # اگر پاسخ داخل بلوک کد باشد، محتوای آن را برمی‌داریم
    block = _JSON_BLOCK.search(cleaned)
    if block:
        cleaned = block.group(1).strip()

    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        # آخرین تلاش: پیدا کردن اولین { تا آخرین }
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            return json.loads(cleaned[start:end + 1])
        raise
