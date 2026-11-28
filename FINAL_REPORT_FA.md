# گزارش نهایی تحویل: دستیار شناسایی و اعتبارسنجی CVE (Agentic RAG)

تاریخ گزارش: ۶ آذر ۱۴۰۵ / ۲۷ نوامبر ۲۰۲۶. این گزارش خلاصه تحویل است. جزئیات اجرا در `README.md`، طراحی در `DESIGN.md`، داده در `DATA.md` و نتایج و تحلیل خطا در `RESULTS.md` قرار دارند.

## ۱. خلاصه پروژه

سامانه از ورودی‌های نامرتب، مانند Banner، Header، خروجی dpkg و متن آزاد، محصول و نسخه را تشخیص می‌دهد و پایگاه دانش ۱۶٬۵۲۶ نقطه‌ای شامل ۷٬۳۴۱ CVE را از منابع عمومی بازیابی می‌کند. بازیابی از نوع هیبریدی است (Dense مبتنی بر BGE و BM25 روی Qdrant). خروجی، یافته‌های رتبه‌بندی‌شده است که احتمال صدق آسیب‌پذیری روی هدف و اثر آن در صورت صدق را جدا نمایش می‌دهد.

موتور قطعی، در هر دور تشخیص دارایی، تطبیق نسخه، بررسی backport، استخراج gateهای پیش‌نیاز و اعمال مشاهدات را انجام می‌دهد و state اولیه می‌سازد. LLM در نقش FIXER و با ابزارهای محدود و ممیزی‌شده این state را بررسی و اصلاح یا تکمیل می‌کند. گزارش توسط کد تولید می‌شود و مطابق schema اعتبارسنجی می‌شود؛ CVE خارج از KB وارد گزارش نمی‌شود و ادعاها منبع دارند.

### نتیجه ۱۰ سناریوی توسعه

| سامانه | نمره |
|---|---:|
| Agent (موتور عمومی + LLM fixer) | **۰٫۹۵** |
| Baseline بدون LLM (همان خط لوله بدون ReAct) | **۰٫۸۱** |

این اعداد از موتور عمومی و بدون تنظیم اختصاصی هر سناریو حاصل شده‌اند. نتایج tuned نیز در `RESULTS.md` گزارش شده‌اند. خروجی سه نمونه چالش و دو سناریوی توسعه در `deliverables/outputs/` ذخیره شده‌اند. ۶۷ آزمون واحد موفق بوده‌اند. سامانه به هدف اتصال نمی‌یابد، exploit اجرا نمی‌کند و میان تطبیق نسخه، تأیید شرایط و اثبات بهره‌برداری تمایز می‌گذارد.

## ۲. وضعیت اقلام تحویلی

| قلم | وضعیت/محل |
|---|---|
| مخزن Git با تاریخچه commit | ۳۰ commit؛ تاریخچه در بخش ۵ |
| چت‌بات قابل اجرا | اجرای API و Qdrant طبق README |
| فیلم ۳ تا ۵ دقیقه‌ای | **نیازمند ضبط توسط تحویل‌دهنده**؛ چک‌لیست در بخش ۶ |
| خروجی سه نمونه و دو سناریوی توسعه | `deliverables/outputs/EX1..EX3` و `DEV_S02`/`DEV_S09`، فایل‌های round JSON، گفتگو و trace؛ خروجی رسمی در `deliverables/official/` |
| DESIGN | تکمیل؛ معماری، تصمیم‌ها، گزینه‌های ردشده و رتبه‌بندی |
| DATA | تکمیل؛ منابع، بخش‌بندی، آمار، شکاف‌ها و نمونه ثابت |
| RESULTS | تکمیل؛ امتیازها، هزینه و تحلیل پنج خطا |
| آزمون‌های واحد | ۳۴ آزمون در `tests/test_versions_evidence.py` و ۳۳ آزمون در `tests/test_ingestion.py`؛ مجموع ۶۷ |

## ۳. محدودیت‌های گزارش‌شده

- **S10 (nginx/Ubuntu، یافته‌های gold با CVSS پایین): نمره ۰٫۶۷** برای هر دو سامانه. علت اصلی، محدودیت انتخاب top-15 پیش از مرحله LLM است. راه‌حل آزمایش‌شده اما مستقرنشده در `RESULTS.md` بخش E1 آمده؛ دامنه تغییر نمره ۰٫۵۴ تا ۰٫۸۰ بوده است.
- برچسب High در S06 دور دوم نوسان دارد؛ حدود ۳۰٪ اجراها Medium باقی می‌مانند. این از محافظ ارتقای برچسب فقط در شرایط ممیزی‌شده ناشی می‌شود (E2).
- انتقال یک counter-mitigate به CVE هم‌خانواده از همان advisory به صورت خودکار انجام نمی‌شود (E3؛ پویایی S04 R2 نمره ۰٫۵۰).
- ممکن است یافته‌ای از نظر KB معتبر باشد ولی در gold سناریو ذکر نشده باشد، مانند CVE-2021-44790 در S02. hard-code کردن پاسخ سناریوها ممنوع است (E4).
- KB در تاریخ ۲۲ تا ۲۴ نوامبر ۲۰۲۶ منجمد شده است؛ trackerهای RHEL و Debian جمع‌آوری نشده‌اند.
- مسیر اجرای LLM بین اجراها نوسان دارد؛ در EX3 اجرای اولیه CVE-26134 را از قلم انداخت و اجرای تحویلی آن را در رتبه ۳ همراه با گزارش تناقض منبع آورد. کنترل state در اختیار موتور قطعی است (E5).

## ۴. نکات قابل دفاع در جلسه دفاع

1. **چرا مدل نویسنده آزاد گزارش نیست؟** ReAct کلاسیک در S02 به علت یافته‌های بی‌منبع، drift ساختار گزارش و seed ناپایدار عملکرد پایین‌تری داشت؛ معماری fixer با محافظ‌های یکسان نتیجه را بهبود داد.
2. **چرا ماشین حالت شواهد؟** تعارض شواهد خاموش بازنویسی نمی‌شود: تعارض به unknown/تناقض تبدیل می‌شود؛ resolve به شاهد قاطع مانند restart یا تأیید بسته نیاز دارد؛ ردهای مستقل نیز طبق قواعد می‌توانند نتیجه را رد کنند. این رفتار با تست تثبیت شده است.
3. **رتبه‌بندی شفاف:** ترکیب ۰٫۶۵ احتمال صدق و ۰٫۳۵ ریسک نرمال‌شده؛ پایه از verdict نسخه و محدودیت Ubuntu تا رسیدن شواهد dpkg.
4. **اختلاف منابع:** در S03، اتحاد بازه‌ها و ثبت تناقض همراه با ترجیح CNA/vendor به بازیابی CVE کمک کرد؛ نمره ۰٫۹۷ در برابر ۰٫۵۷ baseline (افزایش ۰٫۴۰).
5. **بررسی غیرمخرب:** هر پیش‌نیاز نامشخص یک check مشخص با action و نتیجه مورد انتظار در صورت درست/غلط دارد؛ بررسی‌های مشترک چند CVE اولویت می‌گیرند.
6. **شفافیت:** انتخاب chunk در رابط متن بخش و سند دارای مرز chunk را نمایش می‌دهد؛ فیلدهای مهم منبع دارند و point Qdrant به داده خام از طریق `raw_ref` وصل است.

## ۵. تاریخچه commit

```text
a9141d2 chore: project scaffolding (gitignore, deps, challenge statement)
ec57f23 docs: challenge package (assets, schema, evaluator, dev scenarios)
e933180 feat(core): config, product catalog, HTTP client, LLM gateway client
f542465 feat(kb): source collectors and dataset builder
36f253d feat(kb): regex/rule-based normalizers with provenance
2307132 feat(kb): dense/sparse text builders and embeddings
4808745 feat(kb): Qdrant schema, indexes, batched idempotent ingest
ff617fb feat(agent): version comparison, evidence state machine, ranking
8f12335 feat(agent): KB store, hybrid retrieval, version matching
0056758 feat(agent): deterministic asset recognition
e7ae772 feat(agent): LangGraph ReAct agent with guarded tools
4c43a81 test(ingestion): normalizer, text-builder, point-id and payload tests
14b3c27 chore(tools): dataset/Qdrant inspection CLIs
1b0901c chore(deploy): Qdrant server config
ad802d1 docs(data): fixed sample slice
23e4ff6 making ai and agent
a32d3e7 feat(ui): streaming trail with plan phase, budget and language guard
0263b31 feat(ui+api): KEV badges, finding modal, round JSON, KB explorer
2fd1849 feat(eval): headless runner/scorer; Ubuntu banner/dpkg conflict detection
767296c chore: ignore data/uploaded
22f7cef fix(agent): refuse rule_out over unresolved contradictions
0fa02c2 deterministic ranking fixes + evidence-integrity guards
2d8275e redesign: general engine mode + LLM-as-FIXER
4ab6ecc anti-degradation guards
1bd1ecd engine-owned gate tokens + refuted sweep
a257bb7 feat(ui): 3-panel console and results/download UI
192ffa9 web app
81c4409 delivery package: docs, tests, outputs, repro scripts
+ delivery: official run log and ZIP script
```

## ۶. کارهای نهایی که هنوز نیازمند اقدام تحویل‌دهنده‌اند

- [ ] **ضبط فیلم ۳ تا ۵ دقیقه‌ای** (مورد ۱۱-۳ چالش). پیشنهاد: سناریوی `S02_apache_2449_config`. مراحل: بارگذاری S02؛ نمایش سه نتیجه نخست و جزئیات CVE-2021-42013؛ بازکردن chunk و منبع؛ ثبت دو دور مشاهده و نمایش تغییرات/کنارگذاری‌ها؛ نمایش پنل برنامه و مسیر ابزارها؛ دانلود JSON و اجرای ارزیاب روی خروجی.
- [ ] در صورت اطلاع از نرخ/قیمت توکن، بخش هزینه `RESULTS.md` را به واحد پول مناسب تکمیل کنید (مقدار فعلی گزارش‌شده: ۶٫۶ میلیون توکن برای کل اجرا).
- [ ] در README، در صورت نیاز داور به کلید API، نحوه دریافت/تنظیم کلید را مشخص کنید (در حال حاضر توضیح عمومی است).
- [ ] نام، امضا و راه تماس را در بخش ۷ تکمیل کنید.
- [ ] پیش از ارسال، آزمون‌ها را اجرا کنید: `python -m pytest tests -q` و ارزیابی رسمی `python challenge\run_eval.py --pred deliverables/official/agent` برای کنترل تکرارپذیری.
- [ ] ZIP را با `powershell -File tools\make_zip.ps1` بازسازی کنید. فایل شامل Git و deliverables و mockup، بدون `.env` و KB است. اندازه گزارش‌شده حدود ۱٫۲ مگابایت و ۲۷۶ فایل است؛ KB حجیم عمداً حذف شده و اسکریپت بازسازی و نمونه داده در مخزن باقی مانده‌اند.

## ۷. مشخصات تحویل‌دهنده

نام: .................. · تماس: .................. · مخزن: ..................
