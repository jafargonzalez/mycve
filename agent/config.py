"""تنظیمات ایجنت: آدرس سرویس‌ها و پارامترها از فایل .env خوانده می‌شوند."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

# مسیر ریشه پروژه (یک پوشه بالاتر از agent/)
PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

# ---- مدل زبانی (API سازگار با OpenAI) ----
LLM_BASE_URL = os.getenv("llm_url", "").rstrip("/")
LLM_API_KEY = os.getenv("api_key", "")
LLM_MODEL = os.getenv("llm_model", "DeepSeek-V4.1-Flash")

# ---- پایگاه داده برداری Qdrant ----
QDRANT_URL = os.getenv("qdrant_url", "http://localhost:6333")

# ---- رفتار جستجو ----
SEARCH_LIMIT = int(os.getenv("search_limit", "30"))  # تعداد نتایج برداشته‌شده (قابل تنظیم از .env یا UI)

# ---- رفتار بررسی دسته‌ای CVEها ----
BATCH_SIZE = int(os.getenv("batch_size", "10"))  # تعداد CVE در هر کال مدل
STREAM_MAX_TOKENS = int(os.getenv("stream_max_tokens", "8000"))  # سقف توکن هر استریم
