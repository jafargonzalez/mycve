# دستیار شناسایی و اعتبارسنجی آسیب‌پذیری‌ها (Agentic RAG)

این سامانه از روی اطلاعاتی که کاربر درباره یک هدف ارائه می‌کند، محصول و نسخه را تشخیص می‌دهد، CVEهای محتمل را پیدا و رتبه‌بندی می‌کند و برای تأیید یا رد پیش‌نیازهای هر آسیب‌پذیری، بررسی‌های مشخص و غیرمخرب پیشنهاد می‌دهد. سامانه به هدف متصل نمی‌شود و هیچ Exploit یا PoC تولید، دانلود یا اجرا نمی‌کند. ادعاهای گزارش‌شده به تکه‌های منابع موجود در پایگاه دانش قابل ردیابی‌اند.

## محتویات مخزن

| مسیر | کاربرد |
|---|---|
| `kb/` | جمع‌آوری منابع، نرمال‌سازی، ساخت رکوردها و ورود داده به Qdrant |
| `src/` | تشخیص دارایی، بازیابی، مقایسه نسخه و backport، وضعیت شواهد، رتبه‌بندی، Agent، API و CLI |
| `web/index.html` | رابط سه‌پنلی: گفتگو، برنامه و گزارش کار، نتایج و جزئیات CVE و کاوش KB |
| `tests/` | ۶۷ آزمون واحد مرتبط با مقایسه نسخه، وضعیت پیش‌نیازها و ورود داده |
| `challenge/` | بسته چالش، سناریوها، schema و ارزیاب؛ بدون تغییر |
| `docs/` | جزئیات ورود داده و شرح خط لوله Agent |
| `deliverables/` | خروجی‌های نمونه، خروجی سناریوهای توسعه و گزارش تحویل |
| `tools/` | ابزارهای بازسازی داده، بررسی Qdrant و آمار پایگاه دانش |

## پیش‌نیازها

- Python نسخه ۳.۱۱ تا ۳.۱۳ (توسعه با ۳.۱۳ انجام شده است).
- یک endpoint مدل زبانی سازگار با API استاندارد OpenAI.
- حدود ۴ گیگابایت فضای آزاد برای پایگاه دانش و حدود ۲ گیگابایت RAM برای Qdrant و embedding.
- Windows یا Linux. دستورهای زیر برای PowerShell نوشته شده‌اند.

## نصب و آماده‌سازی

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

تنظیمات اتصال را در فایل `.env` قرار دهید؛ کلیدها نباید در مخزن ثبت شوند:

```text
llm_url=http://<your-openai-compatible-host>/v1
api_key=<token>
llm_model=<نام-مدل-روی-gateway>   مثلاً noor-agents-priority
qdrant_url=http://localhost:6333
# اختیاری:
engine_mode=general
```

ساخت پایگاه دانش و ورود داده:

```powershell
python -m kb.build_records
python tools\rebuild_dataset.py
python -m kb.ingest_qdrant
python -m pytest tests -q
```

ساخت و ورود داده قابل ادامه و تکرار است: اجرای دوباره، داده‌های embedding شده را دوباره‌کاری نمی‌کند و وضعیت در `data/ingest_status.json` ثبت می‌شود. ابزار `tools/qdash.py` نیز داشبوردی برای بررسی مجموعه فراهم می‌کند.

**استفاده از پایگاه دانش آماده:** می‌توان `qdrant_url` را به یک Qdrant دارای مجموعه `vulnerabilities_v1` متصل کرد. برنامه و ارزیاب از Qdrant می‌خوانند؛ فایل‌های خام برای بازسازی و نگهداری داده استفاده می‌شوند.

## اجرای چت‌بات

در ترمینال اول Qdrant را اجرا کنید:

```powershell
.\qdrant_server\qdrant.exe --config-path qdrant_server\config\config.yaml
```

در ترمینال دوم برنامه را اجرا کنید:

```powershell
$env:engine_mode='general'
.\.venv\Scripts\python.exe -m uvicorn src.api:app --host 127.0.0.1 --port 8000
```

سپس به `http://127.0.0.1:8000` بروید، یک سناریوی توسعه انتخاب کنید یا اطلاعات هدف را وارد کنید و «بارگذاری» را بزنید. رابط سه بخش اصلی دارد: گفتگو و اقدامات بعدی، برنامه/گزارش مسیر اجرا، و نتایج هر دور. انتخاب CVE جزئیات پیش‌نیازها، بررسی‌ها، منابع و تاریخچه را نمایش می‌دهد؛ انتخاب chunk سند و مرزهای آن را باز می‌کند. فایل JSON هر دور نیز قابل دانلود است.

حالت برنامه با بازخوانی صفحه حفظ می‌شود (localStorage). سامانه تک‌کاربره است و احراز هویت ندارد؛ این موضوع خارج از دامنه چالش بوده است.

## اجرای بدون رابط و ارزیابی

```powershell
$env:engine_mode='general'
.\.venv\Scripts\python.exe -m src.cli --mode both --out out/both --trace

# اجرای چند سناریوی مشخص:
.\.venv\Scripts\python.exe -m src.cli --mode agent --only S01 S02 --out out/agent

# ارزیابی با اسکریپت چالش:
python challenge\run_eval.py --pred out/both/agent --pred out/both/baseline

# ارزیابی داخلی و جدول ابعاد:
.\.venv\Scripts\python.exe -m src.evaluate --all --expected --mode both --out out/both
```

گزارش هر دور هنگام تولید با `challenge/report.schema.json` اعتبارسنجی می‌شود. گزارش نامعتبر، خطاهای schema را چاپ می‌کند. در خروجی بیش از ۱۵ یافته قرار نمی‌گیرد و CVE خارج از پایگاه دانش گزارش نمی‌شود.

## متغیرهای محیطی

| متغیر | مقدار پیش‌فرض | شرح |
|---|---|---|
| `llm_url`, `api_key`, `llm_model` | endpoint / کلید / `noor-agents-priority` | اتصال مدل زبانی |
| `qdrant_url` | `http://localhost:6333` | Qdrant؛ در صورت خالی بودن امکان حالت محلی تعبیه‌شده وجود دارد |
| `qdrant_collection` | `vulnerabilities_v1` | نام مجموعه |
| `engine_mode` | `tuned` | `general` موتور عمومی و رفتار مبنای اعداد RESULTS؛ `tuned` حالت ablation |
| `dense_model`, `sparse_model`, `embed_version` | BGE-small، BM25 | تغییر نسخه embedding نیازمند embedding مجدد است |

## حدود عملکرد و ایمنی

- هیچ اتصال مستقیم به هدف برقرار نمی‌شود؛ اطلاعات از کاربر دریافت می‌شوند.
- کد exploit یا PoC تولید، دریافت یا اجرا نمی‌شود. وجود PoC صرفاً سیگنال ریسک است.
- سامانه میان تطابق نسخه، تأیید شرایط و اثبات بهره‌برداری (که خارج از دامنه است) تمایز می‌گذارد.
- فقط CVEهای موجود در پایگاه دانش و ادعاهای قابل استناد گزارش می‌شوند.

برای نتایج، تحلیل خطاها و هزینه/زمان اجرا به `RESULTS.md` مراجعه کنید.
