# دستیار شناسایی و اعتبارسنجی آسیب‌پذیری‌ها (Agentic RAG)

چت‌باتی که از اطلاعاتی که کاربر دربارهٔ یک هدف می‌دهد، CVEهای محتمل را پیدا و رتبه‌بندی می‌کند، برای هر کدام پیش‌نیازها و روش بررسی غیرمخرب پیشنهاد می‌دهد و با رسیدن شواهد جدید رتبه‌بندی را به‌روز می‌کند. سامانه به هدف متصل نمی‌شود، هیچ Exploit یا PoC تولید/دانلود/اجرا نمی‌کند و هر ادعای گزارش به رکورد منبعی در پایگاه دانش خودش ارجاع دارد.

نسخهٔ انگلیسی: [`README.md`](README.md) ·
طراحی: [`DESIGN.md`](DESIGN.md) / [`DESIGN_EN.md`](DESIGN_EN.md) ·
داده و بخش‌بندی: [`DATA.md`](DATA.md) / [`DATA.EN.md`](DATA.EN.md) ·
نمرات، هزینه و تحلیل خطا: [`RESULTS.md`](RESULTS.md) ·
گزارش نهایی تحویل: [`FINAL_REPORT_FA.md`](FINAL_REPORT_FA.md) / [`FINAL_REPORT.md`](FINAL_REPORT.md) ·
جزئیات ایندکس: [`docs/INGEST.md`](docs/INGEST.md) ·
شرح کامل پایپ‌لاین: [`docs/AGENT_PIPELINE.txt`](docs/AGENT_PIPELINE.txt)

---

## ۱. محتویات مخزن

| مسیر | کاربرد |
| --- | --- |
| `agent/` | ایجنت: حلقهٔ ابزارمحور (`agent_loop.py`)، امتیازدهی و سازندهٔ گزارش (`analyzer.py`، `report.py`، `version_hint.py`)، بازیابی هیبریدی (`search.py`)، کلاینت مدل (`llm.py`)، پرامپت‌ها (`prompts.py`)، بیس‌لاین بدون LLM (`baseline.py`)، نشست (`session.py`)، وب‌اپ FastAPI (`app.py`)، خط فرمان (`cli.py`) |
| `agent/web/index.html` | رابط تک‌فایلی RTL: چت · فهرست و جزئیات CVE · زنجیرهٔ گام‌های ایجنت · دانلود JSON گزارش/بیس‌لاین |
| `tools/` | ابزارهای ایجنت، هر کدام یک ماژول: `baseline`، `extract_asset`، `kb_search`، `analyze_batch`، `add_cve`، `extract_version`، `investigate_conflicts`، `finalize`، `plan`، `synthesize`، `report`، `observe`، `finish` + `policy.py` (انتخاب گام بعد بر اساس وضعیت) + کمکی‌ها: `common.py`، `kb_stats.py` (آمار KB → `data/kb_stats.json`)، `assemble_official.py` (خروجی رسمی + لاگ `run_eval`)، `gen_outputs.py` (بازتولید نمونه‌خروجی‌های بند ۸) |
| `core/` | لایهٔ قطعی و مشترک بدون LLM: تشخیص محصول/دارایی (`assets.py`، `products.py`)، مقایسهٔ نسخه با قواعد dpkg/backport (`versions.py`)، ادغام رکوردهای چند منبع (`kbmatch.py`)، تنظیمات (`config.py`)، ابزار HTTP (`http.py`) |
| `cve-agent-skills/` | شش Skill (`SKILL.md`): تشخیص دارایی، بررسی CVE، ارزیابی شواهد، حل تناقض منابع، برنامه‌ریزی بررسی، اقدام‌های کاربر — به پرامپت‌ها اضافه می‌شوند |
| `kb/` | جمع‌آوری منابع (NVD، CVE.org، KEV، Ubuntu/Debian/RedHat/SUSE/Alma/Amazon/Alpine، مشاورهٔ فروشنده، GHSA، GitLab، CERT، متادیتای بهره‌برداری) + نرمال‌سازی قاعده‌محور + ایندکس Qdrant. نکته: `collect_gitlab.py` وجود دارد ولی در برش فعلی مخزن هیچ رکوردی با منبع `gitlab` نیست (۲۴ منبع، جزئیات در `DATA.md`) |
| `tests/` | ۹۴ تست واحد (مقایسهٔ نسخه و قواعد پیشوند بازه، اعمال مشاهده‌ها، استخراج دارایی/نسخه، ورود داده و نرمال‌سازی، بررسی‌های کاربر) |
| `challenge/` | بستهٔ چالش (سناریوها، اسکیما، `run_eval.py`) — بدون تغییر |
| `deliverables/` | خروجی‌های بند ۱۱: راندهای رسمی agent/baseline و نمونه‌های بند ۸ |
| `data/` | کش خام، رکوردهای نرمال‌شده، کش embedding و مدل‌ها؛ برش ثابت در `data/samples/`؛ ذخیره‌ساز Qdrant در Git نیست |
| `Dockerfile`، `docker-compose.yml` | پشتهٔ یک‌دستوری: `qdrant` + ایندکس یک‌بارهٔ `kb` + `api` (+ پروفایل اختیاری `collect`) |
| `scripts/` | اسکریپت‌های داخل کانتینر (`docker_kb.sh`، `docker_collect.sh`) |
| `docs/` | `INGEST.md` (جزئیات ایندکس) و `AGENT_PIPELINE.txt` (شرح کامل ایجنت) |

پایگاه دانش در لحظهٔ تحویل: **۲۱٬۲۹۳ رکورد = ۲۱٬۲۹۳ نقطهٔ Qdrant**، **۸٬۴۲۶ CVE یکتا**، **۲۴ منبع**، **۲۱ پوشهٔ محصول** (۲۰ محصول دامنه + `unmapped`). آمار کامل و شکاف‌ها در `DATA.md`.

## ۲. پیش‌نیازها

* پایتون ۳٫۱۱ تا ۳٫۱۳ (توسعه روی ۳٫۱۳)
* درگاه مدل زبانی سازگار با OpenAI + کلید (ایجنت لازم دارد؛ بیس‌لاین نه)
* Docker Desktop (برای شروع یک‌دستوری) یا باینری محلی Qdrant
* حدود ۴ گیگابایت دیسک آزاد و ~۲ گیگابایت رم

## ۳. شروع سریع — Docker Compose (توصیه‌شده، یک دستور)

```powershell
# ۱) فایل .env را از نمونه بسازید و سه خط مدل را پر کنید
Copy-Item .env.example .env      # llm_url / api_key / llm_model

# ۲) ساخت و بالا آوردن
docker compose up -d --build     # چت‌بات: http://localhost:8000 ; Qdrant: http://localhost:6333/dashboard
```

| سرویس | نقش |
| --- | --- |
| `qdrant` | پایگاه برداری (کالکشن `vulnerabilities_v1`، dense BGE + sparse BM25) با ولوم مجزا |
| `kb` | یک‌بار: اگر `data/vulnerability_dataset` خالی باشد `python -m kb.build_records` را اجرا می‌کند و سپس `python -m kb.ingest_qdrant` (idempotent و قابل ادامه). `api` منتظر موفقیت آن می‌ماند |
| `api` | FastAPI + رابط وب روی پورت **۸۰۰۰** (`uvicorn agent.app:app`) |
| `collect` | پروفایل اختیاری برای دریافت خام منابع؛ فقط روی ماشین تمیز بدون `data/raw` لازم است |

نکته‌ها:

* **داده روی هاست** در `./data` می‌ماند و روی `/app/data` مانت می‌شود؛ بار دوم سریع است.
* در ایندکس کامل اول، `kb` حدود ۲۱ هزار رکورد را embed می‌کند (روی ۱۲ هسته ≈۳۵ دقیقه، بدون خطا). پیشرفت: `docker compose logs -f kb`.
* **اگر `qdrant.exe` محلی روشن است، قبل از `docker compose up` آن را ببندید** — هر دو روی پورت ۶۳۳۳ می‌نشینند.
* تغییر حالت‌های فرعی ایندکس داخل کانتینر (آرگومان‌ها بعد از نام اسکریپت می‌آیند؛ چون `command` خودِ اسکریپت است):

  ```powershell
  docker compose run --rm kb bash scripts/docker_kb.sh --limit 30 --dry-run
  docker compose run --rm kb bash scripts/docker_kb.sh --products openssh
  ```

* کلید API فقط از `.env` خوانده می‌شود و در ایمیج ذخیره نمی‌شود.

## ۴. شروع سریع — توسعهٔ محلی (venv)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# .env: llm_url، api_key، llm_model (+ qdrant_url=http://localhost:6333)

# بازسازی آفلاین پایگاه دانش از کش خام (شبکه فقط برای مقابله‌های اولیه لازم است)
python -m kb.collect_nvd          # … و بقیهٔ kb.collect_*
python -m kb.build_records        # data/raw -> data/vulnerability_dataset/<product>/*.json
python -m kb.ingest_qdrant        # dataset  -> کالکشن Qdrant

python -m pytest tests -q         # 94 passed

# اجرای چت‌بات
$env:qdrant_url='http://localhost:6333'
.\.venv\Scripts\python.exe -m uvicorn agent.app:app --host 127.0.0.1 --port 8000
```

Qdrant محلی را می‌توانید با `.\qdrant_server\qdrant.exe --config-path qdrant_server\config\config.yaml` یا `docker compose up -d qdrant` بالا بیاورید.

## ۵. کار با چت‌بات

<http://localhost:8000> را باز کنید (فارسی/RTL، تک‌کاربره، بدون احراز هویت).

1. **مشخصات هدف** را بنویسید (متن آزاد، بنر، هدر، خروجی `dpkg -l`، پورت‌ها…) و **تحلیل** را بزنید.
2. **پنل CVEها**: گروه‌های *تأیید شده / نامشخص / رد شده / نامرتبط*. هر کارت: رتبه، برچسب و عدد احتمال صدق، ریسک، اثر، `why`، **پیش‌نیازها** با وضعیت و شاهد، **بررسی‌های غیرمخرب پیشنهادی** (با «اگر درست/اگر غلط» و CVEهای دیگری که همان بررسی روشن می‌کند)، تناقض‌های منابع و **منابع** با لینک سند اصلی (منبع مبنا مشخص است).
3. **زنجیرهٔ ایجنت** زیر جعبهٔ پیام، توالی واقعی ابزارهای اجراشده در همین ران را نشان می‌دهد.
4. **کارت بررسی‌های بعدی** زیر پاسخ؛ نتیجهٔ بررسی‌ها را در چت بنویسید — دور بعد **همهٔ CVEها** را بازبینی می‌کند (تأییدشده/ردشده هم ممکن است عوض شود)، `changes` را ثبت و تناقض را صریح گزارش می‌کند.
5. **گزارش JSON** فایل `round_N.json` مطابق `challenge/report.schema.json` را نشان/دانلود می‌کند؛ **بیس‌لاین JSON** خروجی نسخهٔ بدون LLM را؛ **گفتگوی جدید** نشست تازه می‌سازد.

ست‌ریتم `POST /api/analyze/stream` (SSE) و نسخهٔ معمولی `POST /api/analyze` (برای اسکریپت) در دسترس‌اند.

## ۶. اجرای بدون رابط + ارزیابی (قرارداد بند ۹)

```powershell
# ایجنت روی هر ۱۰ سناریوی توسعه  -> out/agent/agent/<scenario>/round_N.json
.\.venv\Scripts\python.exe -m agent.cli --out out/agent

# زیرمجموعه / سایر گزینه‌ها
.\.venv\Scripts\python.exe -m agent.cli --out out/agent --only S01 S07
.\.venv\Scripts\python.exe -m agent.cli --out out/mixed --mode both   # agent + بیس‌لاین بدون LLM
.\.venv\Scripts\python.exe -m agent.cli --out out/agent --rounds 3 --scenarios challenge\dev_scenarios

# ارزیابی با اسکریپت خود چالش (همان متریک آزمون مخفی)
.\.venv\Scripts\python.exe challenge\run_eval.py --scenarios challenge\dev_scenarios --pred out\agent\agent -v
```

* ورودی: پوشهٔ یک سناریو (`profile.json` + `observations_1.json` + `observations_2.json`)؛ خروجی: یک JSON معتبر برای هر دور. هر گزارش هنگام نوشتن با اسکیمای چالش اعتبارسنجی می‌شود و خطاها چاپ می‌شوند.
* `--mode baseline` نسخهٔ قطعی بدون LLM را از همان مسیر اجرا می‌کند تا مقایسهٔ منصفانه باشد.
* گزارش هرگز CVE خارج از پایگاه دانش ندارد و بیش از ۱۵ یافته نمی‌شود.

## ۷. متغیرهای محیطی

| متغیر | پیش‌فرض | معنا |
| --- | --- | --- |
| `llm_url` | – | آدرس پایهٔ درگاه OpenAI (با `/v1`) |
| `api_key` | – | توکن درگاه |
| `llm_model` | `DeepSeek-V4.1-Flash` | نام مدل روی درگاه |
| `qdrant_url` | `http://localhost:6333` (ایجنت) | آدرس Qdrant (در `kb` اگر خالی باشد حالت embedded) |
| `search_limit` | `30` | تعداد CVE کاندید هر جستجو (در UI هم قابل تغییر است) |
| `batch_size` | `10` | تعداد CVE در هر کال مدل |
| `stream_max_tokens` | `8000` | سقف توکن هر کال مدل |
| `data_dir` | `<repo>/data` | ریشهٔ داده/مدل‌ها (کانتینر مقدار `/app/data` را می‌دهد) |
| `qdrant_collection` | `vulnerabilities_v1` | نام کالکشن |
| `dense_model`، `sparse_model`، `embed_version` | `BAAI/bge-small-en-v1.5`، `Qdrant/bm25`، `bge-small-en-v1.5+Qdrant-bm25+v1` | تغییر `embed_version` باعث re-embed می‌شود |
| `ingest_batch` | `64` | اندازهٔ دستهٔ ایندکس |

## ۸. بازسازی پایگاه دانش از صفر

```powershell
# ۱) دریافت خام (شبکه) — پاسخ‌ها در data/raw کش و پس از آن تغییر نمی‌کنند
python -m kb.collect_nvd; python -m kb.collect_kev; python -m kb.collect_ubuntu
python -m kb.build_records
python -m kb.collect_cveorg; python -m kb.collect_ghsa; python -m kb.collect_gitlab
python -m kb.collect_vendor; python -m kb.collect_advisories; python -m kb.collect_cert
python -m kb.collect_distros; python -m kb.collect_exploits
# یا یک‌جا:  docker compose --profile collect run --rm collect

# ۲) رکوردها -> Qdrant (قابل ادامه؛ پیشرفت زنده در data/ingest_status.json)
python -m kb.ingest_qdrant   # --products openssh,activemq  --sources nvd  --limit 50 --dry-run  --recreate  --retry-failed

# ۳) آمار DATA.md
python tools\kb_stats.py     # -> data/kb_stats.json

# ۴) بررسی‌های بدون LLM
python -m agent.baseline "Apache HTTP Server 2.4.49"
python -m agent.cli --mode baseline --out out\b --only S01
```

برش ثابت `data/samples/` شکل خام منابع، رکورد نرمال‌شده و متن واقعی تکه‌ها را نشان می‌دهد تا بدون دانلود مجموعهٔ حجیم قابل بازبینی باشد.

## ۹. تست‌ها

```powershell
.\.venv\Scripts\python.exe -m pytest tests -q     # 94 passed
```

| فایل | پوشش |
| --- | --- |
| `tests/test_versions.py` | مقایسهٔ نسخه (عمومی/dpkg)، ارث‌بری پیشوند بازه (`13.0`–`92.19` در `13.1-…`)، حکم backport |
| `tests/test_agent_observation.py` | قواعد مشاهده، انتخاب دامنه (بازبینی همهٔ CVEها)، ارتقای شاهد نسخه |
| `tests/test_extract_version.py` | استخراج نسخه از متن توصیف |
| `tests/test_add_cve.py` | ابزار CVE ارجاعی فقط CVE موجود در KB را می‌پذیرد |
| `tests/test_user_checks.py` | بررسی‌های مشترک، حذف بررسی برای پیش‌نیاز تأییدشده، یکسان‌سازی متن بررسی |
| `tests/test_ingestion.py` | قواعد نرمال‌سازی، ساخت payload، شناسهٔ نقطه، آمار KB |

## ۱۰. چه کاری را سامانه انجام نمی‌دهد (بند ۱۰)

* اتصال به هدف — همهٔ مشاهدات از پیام کاربر می‌آید؛
* تولید/دانلود/اجرای کد بهره‌برداری (متادیتای بهره‌برداری فقط سیگنال ریسک است و PoC به‌تنهایی هیچ پیش‌نیازی را تأیید نمی‌کند)؛
* ادعای «اثبات بهره‌برداری» — سه سطح تطبیق نسخه، تأیید شرایط و اثبات بهره‌برداری (خارج از دامنه) جدا هستند؛
* آوردن CVE خارج از KB یا ادعای بی‌منبع؛
* احراز هویت، چندکاربری یا استقرار ابری (خارج از دامنه).

## ۱۱. شکاف‌ها و محدودیت‌های صادقانه

* **یک سناریو از نسخهٔ بدون LLM پایین‌تر است:** S10 (ایجنت ۰٫۵۷ در برابر بیس‌لاین ۰٫۷۲). تنها سناریوی از ده سناریو است؛ علت تداخل قاعدهٔ رتبه‌بندی ریسک‌محور با حکم `version_out_of_range` است (`RESULTS.md` §۵، E5). میانگین ۱۰ سناریو: ۰٫۸۱ ایجنت / ۰٫۵۵ بیس‌لاین.
* **صفحهٔ کاوش پایگاه دانش** هنوز در UI نیست: منابع با نام + لینک + `chunk_id` + «پشتیبان چه ادعایی است» نمایش داده می‌شوند، اما نمایش متن تکه و مرز بخش‌ها (بند ۶–۷) فعلاً فقط روی دیسک است (`data/vulnerability_dataset` و `data/samples/05_current_chunks.md`).
* ورودی **Nmap XML** (امتیاز اضافی) و **بازیابی زندهٔ وب/GHSA** (امتیاز اضافی) پیاده نشده‌اند؛ پایگاه دانش برشی از ۲۲ نوامبر تا ۲۳ دسامبر ۲۰۲۶ است.
* نوسان مدل زیاد است: یک پرامپت ثابت می‌تواند ۰٫۲± روی `run_eval` جابه‌جا کند (تحلیل خطا در `RESULTS.md`). چند سناریو در دور ۱ یک CVE را جا می‌اندازند.
* ۴۰٫۶٪ رکوردها بازهٔ نسخهٔ ماشین‌خوان ندارند (KEV، ردیف توزیع، CERT)؛ این CVEها در تطبیق نسخه فقط «نامشخص» می‌توانند باشند.
* `data/vulnerability_dataset`، `data/raw`، `data/models` و ذخیره‌ساز Qdrant در Git نیستند (حجم)؛ جمع‌آوری‌کننده‌ها و برش `data/samples/` بازتولید را ممکن می‌کنند.
