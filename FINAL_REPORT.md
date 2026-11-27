# گزارش نهایی تحویل — دستیار شناسایی و اعتبارسنجی CVE (Agentic RAG)

> این فایل گزارش جمع‌بندی فارسی است. مدارک فنی اصلی:
> `README.md` (اجرا) · `DESIGN.md` (معماری) · `DATA.md` (داده/بخش‌بندی) ·
> `RESULTS.md` (نمرات و خطاها). تاریخ تحویل: ۱۴۰۵/۰۹/۰۶ (2026-11-27).

## ۱. خلاصه یک‌صفحه‌ای

سامانه‌ای ساختم که از متن نامرتب ورودی (بنر، هدر، خروجی dpkg، توضیح آزاد)
محصول و نسخه را تشخیص می‌دهد، پایگاه دانش ۱۶٬۵۲۶ تکه‌ای (۷٬۳۴۱ CVE از ۱۷
منبع عمومی: NVD، CVE.org، ردیاب Ubuntu، KEV، مشاوره‌های فروشندگان، GHSA،
CERT-EU) را با بازیابی هیبریدی (BGE dense + BM25 روی Qdrant) می‌کاود، و
فهرست رتبه‌بندی‌شده‌ای می‌دهد که **احتمال صدق** و **اثر** را جدا نشان می‌دهد.
معماری اصلی: یک **موتور قطعی** (بدون LLM) هر دور را seed می‌کند — تشخیص
دارایی، مقایسه نسخه با الگوریتم dpkg برای backport، دروازه‌های پیش‌نیازِ
استخراج‌شده از مشاوره‌ها، و اعمال مکانیکی مشاهدات — و LLM در نقش **FIXER**
فقط با ابزارهای محدود و ممیزی‌شده همان پیش‌نویس را اصلاح/تکمیل می‌کند.
گزارش هر دور را کد می‌سازد (نه مدل)، پس همیشه schema-valid، بدون CVE
بیرون از KB، و با منبع برای هر ادعا است.

**نتیجه روی ۱۰ سناریوی توسعه با همان متریک آزمون مخفی (`run_eval`):**

| سامانه | نمره |
|---|---|
| ایجنت (موتور عمومی + LLM fixer) | **۰٫۹۵** |
| Baseline بدون LLM (همان خط لوله، بدون ReAct) | **۰٫۸۱** |

هر دو عدد با موتور «عمومی» (بدون هیچ تنظیم per-scenario) به‌دست آمده‌اند؛
عدد tuned هم شفاف گزارش شده (`RESULTS.md` §۴). سه نمونه بند ۸ و دو سناریوی
توسعه با همان چت‌بات اجرا و در `deliverables/outputs/` بایگانی شده‌اند.
۶۷ تست واحد سبز. محدودیت‌های امنیتی بند ۱۰ رعایت شده: هیچ اتصال به هدف،
هیچ کد exploit، تفکیک صریح «تطابق نسخه / تأیید شرایط / اثبات بهره‌برداری».

## ۲. اقلام تحویلی بند ۱۱ — وضعیت تک‌تک

| # | قلم | وضعیت | کجا |
|---|---|---|---|
| ۱ | مخزن Git با تاریخچه کامیت (نه یک کامیت) | ✅ ۳۰ کامیت تشکیلاتی | `git log`؛ فهرست کامل §۵ همین فایل |
| ۲ | چت‌بات قابل اجرا با یک دستور | ✅ | `README.md` §۴: `uvicorn src.api:app` (+ qdrant). کلید API: فایل `.env` (مستند در README §۳) |
| ۳ | فیلم ۳-۵ دقیقه‌ای از یک سناریوی کامل | ⚠️ **باید خودت ضبط کنی** | آماده ضبط: S02 را در UI باز کن؛ سناریوی پیشنهادی و چک‌لیست صحنه‌ها در §۶ همین فایل |
| ۴ | نمونه خروجی ۳ نمونه بند ۸ + ۲ سناریو توسعه، همه دورها (JSON + گفتگو) | ✅ | `deliverables/outputs/EX1..EX3` و `DEV_S02`/`DEV_S09` (round_N.json + dialogue.md + trace.json)؛ خروجی رسمی نمره‌دار: `deliverables/official/` |
| ۵ | DESIGN.md (≤۳ صفحه) با ۳ تصمیم + گزینه کنارگذاشته | ✅ | `DESIGN.md` |
| ۶ | DATA.md (منابع، ادغام، بخش‌بندی، آمار، شکاف‌ها، برش ثابت) | ✅ | `DATA.md` + برش `data/samples/` |
| ۷ | RESULTS.md (نمرات agent/baseline، هزینه، ≥۳ تحلیل خطا) | ✅ | `RESULTS.md` (۵ تحلیل خطا با ریشه‌یابی) |
| ۸ | تست واحد مقایسه نسخه + به‌روزرسانی پیش‌نیازها | ✅ | `tests/test_versions_evidence.py` (۳۴ تست) + `tests/test_ingestion.py` (۳۳ تست) |

## ۳. محدودیت‌های خودِ سامانه (صادقانه، همان‌طور که چالش امتیاز می‌دهد)

- **S10 (nginx/Ubuntu با gold های کم‌CVSS): ۰٫۶۷** — هم ایجنت هم baseline.
  ریشه: برش top-15 seed قبل از دیدن LLM. راه‌حل اندازه‌گیری‌شده ولی
  عمداً مستقرنشده در `RESULTS.md` §۳-E1. واریانس ۰٫۵۴–۰٫۸۰.
- برچسب high در S06 R2 نوسان دارد (~۳۰٪ دورها medium می‌ماند) — هزینهٔ
  گارد «relabel فقط ارتقاع ممیزی‌شده» (E2).
- تسرین یک کانتر‌میتigate به CVE خواهر از همان خانواده advisory خودکار نیست
  (E3، S04 R2 dynamics ۰٫۵۰).
- گزارش‌های صادقانه ولی خارج از gold (مثل CVE-2021-44790 در S02) وجود دارد —
  KB می‌گوید صدق می‌کند، مرجع سناریو فهرست نکرده؛ hard-code کردن پاسخ
  سناریو ممنوع است (E4).
- KB مثل تاریخ جمع‌آوری (۲۲–۲۴ نوامبر ۲۰۲۶) منجمد است؛ distribution های
  RHEL/Debian جمع نشده‌اند (`DATA.md` §۵).
- نوسان مسیر LLM بین اجراها وجود دارد (EX3 بار اول 26134 را جا انداخت؛
  اجرای تحویلی rank 3 با گزارش تناقض منبع). به‌خاطر همین **حالت** دست LLM
  نیست، موتور قطعی است (`RESULTS.md` E5).

## ۴. نکات فنی قابل‌دفاع در جلسه دفاع (۴۵ دقیقه)

1. **چرا LLM نویسنده نیست؟** ReAct کلاسیک روی S02 نمره ۰٫۴۷ می‌گرفت
   (یافته‌های بی‌منبع، schema drift، seed ناپایدار)؛ همان گاردها روی
   معماری fixer همان سناریو را ۱٫۰۰ کرد. (`DESIGN.md` §۵.۱)
2. **چرا state machine شواهد؟** سه حالت تعارض با تست میخکوب شده:
   تعارض ۱-به-۱ → unknown + تناقض (بی‌صدا جایگزین نمی‌شود)؛ `resolve` با
   شاهد restart → رد قطعی؛ دو رد مستقل → رد. (`tests/test_versions_evidence.py`)
3. **فرمول رتبه‌بندی شفاف:** ۰٫۶۵×احتمال + ۰٫۳۵×(ریسک/۱۰)، پایه از verdict
   نسخه، Ubuntu سقف ۰٫۳۰ تا شاهد dpkg — با مثال S01 توضیح بده.
4. **تناقض منبع:** S03 = همان نمونه ۳؛ اتحاد بازه‌ها + تناقض ثبت‌شده +
   ترجیح CNA/فروشنده. امتیاز ۰٫۹۷ در مقابل ۰٫۵۷ baseline (+۰٫۴۰).
5. **بند ۵٫۲ (بررسی غیرمخرب مشخص):** هر پیش‌نیاز unknown یک چک با
   action+expect_if_true+expect_if_false دارد؛ چک‌های چند-CVE‌ای اول
   می‌آیند (S02: همان `<Directory />` هر دو CVE را روشن می‌کند).
6. **بند ۷ (شفافیت):** کلیک روی chunk در UI = متن تکه + سند با مرز
   تکه‌ها؛ هر فیلد مهم با منبعش؛ نقطه Qdrant به `raw_ref` فایل خام وصل است.

## ۵. تاریخچه کامیت‌ها (۳۰ کامیت، به ترتیب؛ سه کامیت آخر بسته تحویل است)

```text
a9141d2 chore: project scaffolding (gitignore, deps, challenge statement)
ec57f23 docs: challenge package (statement assets, schema, evaluator, dev scenarios)
e933180 feat(core): config, product catalog, HTTP client, LLM gateway client
f542465 feat(kb): source collectors and dataset builder (NVD, CVE.org, Ubuntu, GHSA, KEV, CERT, vendor)
36f253d feat(kb): regex/rule-based normalizers with per-rule provenance
2307132 feat(kb): dense/sparse text builders and BGE+BM25 embedding wrappers
4808745 feat(kb): Qdrant collection schema, payload indexes, batched idempotent ingest CLI
ff617fb feat(agent): version comparison (dpkg+generic), evidence state machine, transparent ranking
8f12335 feat(agent): first-pass KB store, hybrid retrieval, deterministic version matching
0056758 feat(agent): deterministic asset recognition from banners/headers/artifacts
e7ae772 feat(agent): LangGraph ReAct agent with guarded KB tools (first pass)
4c43a81 test(ingestion): normalizer, text-builder, point-id and payload unit tests (33 passing)
14b3c27 chore(tools): dataset/Qdrant inspection CLIs, local dashboard, embedding smoke test
1b0901c chore(deploy): Qdrant server config
ad802d1 docs(data): fixed sample slice - raw shapes, normalized records, chunk boundaries
23e4ff6 making ai and agent
a32d3e7 feat(ui): streaming trail with plan phase, 3-attempt budget, language guard
0263b31 feat(ui+api): KEV badges, finding detail modal, round-JSON download, KB doc explorer
2fd1849 feat(eval): headless scenario runner+scorer; Ubuntu banner/dpkg conflict detection
767296c chore: ignore data/uploaded
22f7cef fix(agent): refuse rule_out over unresolved contradictions; resolve=true only on restart
0fa02c2 deterministic ranking fixes (S02 1.00) + LLM evidence-integrity guards; S02 0.47->0.95
2d8275e Redesign: general engine mode + LLM-as-FIXER with bounded audited tools
4ab6ecc Anti-degradation guards (gen_final2 0.83 -> 0.91)
1bd1ecd Engine-owned gate tokens + end-of-round refuted sweep: gen_final6 0.95/0.81
a257bb7 feat(ui): 3-panel console (chat+next-actions, plan/worklog, results, CVE modal, downloads)
192ffa9 web app
81c4409 Delivery package: README/DESIGN/DATA/RESULTS, FINAL_REPORT, 34 unit tests,
          generated outputs (EX1-3 + DEV_S02/S09), official runs, repro scripts
+  delivery: official run log / dedup-safe make_zip script (git log --oneline -2)
```

## ۶. کارهایی که فقط خودت می‌توانی بکنی (چک‌لیست قبل از تحویل)

- [ ] **فیلم ۳-۵ دقیقه** (بند ۱۱-۳). سناریوی پیشنهادی: S02_apache_2449_config.
      ترتیب صحنه‌ها: (۱) باز کردن UI + انتخاب S02 + بارگذاری؛ (۲) سه رتبه اول
      + کلیک روی CVE-2021-42013 → مودال جزئیات (پیش‌نیازها/شاهد/بررسی‌ها)؛
      (۳) کلیک روی یک chunk → سند با مرز تکه‌ها (بند ۷)؛ (۴) «مشاهدات دور
      بعد» دو بار → تغییرات و کنار‌گذاشته‌ها با دلیل؛ (۵) پنل پلن → گام‌های
      ابزار (بند ۶ مسیر Agent)؛ (۶) ⬇ JSON دور → باز کردن فایل + اجرای
      `run_eval.py` روی پوشه out و نشان دادن نمره. کل ≈۴ دقیقه.
- [ ] اگر قیمت توکن سازمان را می‌دانی، `RESULTS.md` §۲ را با ریال/دلار پر کن
      (فعلاً خام: ۶٫۶M توکن برای کل ران).
- [ ] `README.md` §۳: اگر داور باید کلید خودش را بگذارد، آدرس/نحوه گرفتن
      کلید را یک خط اضافه کن (فعلاً generic نوشته شده).
- [ ] در `FINAL_REPORT.md` §۷ نام/امضا و راه تماس را پر کن.
- [ ] قبل از ارسال: `python -m pytest tests -q` (67 passed) و
      `python challenge\run_eval.py --pred deliverables/official/agent` را
      خودت اجرا کن تا تکرارپذیری جلوی داور هم ثابت شود.
- [ ] زیپ آماده: با `powershell -File tools\make_zip.ps1` ساخته/بازسازی می‌شود
      (همه فایل‌های گیت + deliverables + mockup؛ بدون `.env` و بدون KB).
      فعلی: `deliverable.zip` ≈۱٫۲ مگابایت، ۲۷۶ فایل. KB ۵۰۰مگابایتی عمداً
      بیرون است (اسکریپت بازسازی + برش نمونه `data/samples/` داخل است).

## ۷. تحویل‌دهنده

نام: ..................  ·  تماس: ..................  ·  مخزن: ..................
