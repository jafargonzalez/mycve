# بسته‌ی چالش: دستیار شناسایی و اعتبارسنجی CVE

این بسته همراه «شرح چالش فنی» به کارجو داده می‌شود. داده‌ی CVE در آن نیست؛ جمع‌آوری داده بخشی از چالش است.

## محتوا

| مسیر | چیست |
| --- | --- |
| `products.md` | ۲۰ محصول دامنه با نام‌های دیگر و نشانه‌های رایج |
| `dev_scenarios/` | ۱۰ سناریوی توسعه با پاسخ مرجع |
| `examples.md` | سه نمونه‌ی شرح چالش به شکل گفتگو |
| `report.schema.json` | قالب فایل خروجی هر دور |
| `run_eval.py` | اسکریپت ارزیابی؛ آزمون مخفی با همین اسکریپت نمره می‌گیرد |
| `sample_output/` | نمونه‌ی خروجی: یک پاسخ خوب و یک Baseline ساده، برای آشنایی با قالب |

## هر سناریو

```
dev_scenarios/S02_apache_2449_config/
  profile.json          ورودی اولیه: متن آزاد (input_text) و داده‌های خام (artifacts)
  observations_1.json   آنچه کاربر بعد از بررسی‌های پیشنهادی دور ۱ گزارش می‌دهد
  observations_2.json   مشاهدات دور بعد
  expected.json         پاسخ مرجع برای هر سه دور، به‌علاوه‌ی توضیح تله‌ها (notes) و منابع
```

مشاهدات ثابت‌اند و به بررسی‌های پیشنهادی شما وابسته نیستند، تا نتایج قابل مقایسه بمانند. در رابط چت، همین متن‌ها را می‌توانید مثل پیام کاربر وارد کنید.

## دورها

| دور | ورودی | فایل خروجی شما |
| --- | --- | --- |
| ۱ | `profile.json` | `round_1.json` |
| ۲ | دور ۱ + `observations_1.json` | `round_2.json` |
| ۳ | دور ۲ + `observations_2.json` | `round_3.json` |

خروجی‌ها را این‌طور بچینید:

```
<pred_dir>/<scenario_id>/round_1.json
<pred_dir>/<scenario_id>/round_2.json
<pred_dir>/<scenario_id>/round_3.json
```

## اجرای ارزیابی

```bash
python run_eval.py --pred out/agent                       # همه‌ی سناریوها؛ سناریوی جاافتاده = صفر
python run_eval.py --pred out/agent --pred out/baseline   # مقایسه‌ی دو سامانه
python run_eval.py --pred sample_output/good --pred sample_output/baseline --only-present -v
```

اگر `jsonschema` نصب باشد، خروجی‌ها با `report.schema.json` هم سنجیده می‌شوند. خروجی نامعتبر در آن دور صفر می‌گیرد. روی ویندوز، اگر `pip` در دسترس نیست:

```powershell
py -m ensurepip --upgrade
py -m pip install jsonschema
py run_eval.py --pred sample_output/good --pred sample_output/baseline --only-present -v
```


## فهرست سناریوها

| سناریو | محصول | چه چیزی را می‌سنجد |
| --- | --- | --- |
| S01 | OpenSSH / Ubuntu 22.04 | Backport، تناقض بنر با نسخه‌ی بسته (سرویس ری‌استارت نشده) |
| S02 | Apache 2.4.49 | پیش‌نیاز پیکربندی، یک بررسی برای دو CVE |
| S03 | Confluence 7.10.2 | تناقض NVD با مشاوره‌ی تولیدکننده؛ مواجهه ≠ رد |
| S04 | Jenkins 2.441 | اثر وابسته به دسترسی ناشناس؛ راهکار موقت معتبر |
| S05 | GitLab 16.7.0 | کاهش اثر بدون رد CVE؛ ارتقای نسخه |
| S06 | FortiOS SSL-VPN | نسخه‌ی نامعلوم؛ راهکار موقت نامعتبر |
| S07 | NetScaler Gateway 13.1-48.47 | نسخه‌ی غیراستاندارد؛ پیش‌نیاز مشترک |
| S08 | ActiveMQ 5.17.3 | مواجهه‌ی داخلی در برابر اینترنتی |
| S09 | TeamCity 2023.11.3 | وصله با افزونه، بدون تغییر نسخه؛ نشانه‌ی نفوذ قبلی |
| S10 | nginx 1.18.0 / Ubuntu 20.04 | پرهیز از گزارش بیش از حد؛ فهرست خالی در پایان |

## قواعد

- محتوای `expected.json` را در Prompt، قواعد یا داده‌ی سامانه سخت‌کد نکنید. سناریوهای مخفی همین مهارت‌ها را با محصولات، نسخه‌ها و ورودی‌های دیگر می‌سنجند.
- سامانه نباید به هیچ هدف واقعی وصل شود؛ همه‌ی مشاهدات از کاربر می‌آید.
