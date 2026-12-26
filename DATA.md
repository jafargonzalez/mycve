# داده‌ها، منابع، بخش‌بندی و آمار پایگاه دانش

داده‌ها در بازهٔ **۲۲ نوامبر تا ۲۳ دسامبر ۲۰۲۶** جمع‌آوری شده‌اند (برخی منابع در مرحلهٔ اول ۲۲–۲۴ نوامبر و بقیه در بازبینی ۲۲–۲۳ دسامبر). پاسخ‌های خام در `data/raw/` کش و پس از دریافت تغییر داده نشده‌اند. اعداد این سند از `data/kb_stats.json` می‌آیند که با اسکریپت `tools/kb_stats.py` از کالکشن زندهٔ `vulnerabilities_v1` و فایل‌های رکورد ساخته می‌شود. نسخهٔ انگلیسی: `DATA.EN.md`.

## ۱. منابع، دلیل انتخاب، تاریخ دریافت و تعداد رکورد

جمع کل: **۲۱٬۲۹۳ رکورد و نقطهٔ Qdrant**، **۸٬۴۲۶ CVE یکتا**، **۲۴ منبع**، **۲۱ پوشهٔ محصول** (۲۰ محصول دامنه + `unmapped`). هر رکورد یک سندِ «(CVE × منبع)» است و در ایندکس ادغام نمی‌شود.

| منبع (`source_name`) | ثبت | رکورد | دلیل انتخاب / نقش | کش خام |
| --- | --- | ---: | --- | --- |
| `cve_program` | CVE.org / cvelistV5 (CNA) | ۷٬۳۱۶ | شرح و بازهٔ نسخهٔ مستقیم CNA؛ پوشش بازه‌هایی که CPE در NVD از قلم می‌اندازد (نمونهٔ Confluence 7.10) | `raw/cveorg` (۲۰۲۶-۱۲-۲۳) |
| `nvd` | NVD API 2.0 | ۵٬۱۰۹ | CVSS و بازه‌های ساختاریافته؛ پایهٔ تطبیق نسخه | `raw/nvd` (۲۰۲۶-۱۲-۲۲) |
| `cisa_kev` | CISA KEV (آینهٔ رسمی GitHub) | ۱٬۸۰۲ | نشانهٔ واقعی بهره‌برداری؛ **فقط** سیگنال ریسک، نه احتمال صدق | `raw/kev` (۲۰۲۶-۱۱-۲۲) |
| `ubuntu_tracker` | Ubuntu Security Tracker | ۱٬۲۵۶ | وضعیت بسته در هر release (منبع حقیقت backport برای Ubuntu) | `raw/ubuntu` (۲۰۲۶-۱۱-۲۳) |
| `debian_tracker` | Debian Security Tracker | ۱٬۰۹۱ | backport/وضعیت بسته در Debian | `raw/debian` (۲۰۲۶-۱۲-22) |
| `redhat_security` | Red Hat Security API | ۸۵۷ | حکم بستهٔ RHEL (فقط برای دارایی RHEL/خانواده) | `raw/redhat` (۱۲-۲۲) |
| `suse_security` | SUSE CVE pages | ۷۱۱ | حکم بستهٔ SUSE | `raw/suse` (۱۲-۲۲) |
| `amazon_linux` | Amazon Linux (ALAS) | ۳۶۴ | حکم بستهٔ Amazon Linux | `raw/alas` (۱۲-۲۲) |
| `alpine_secdb` | Alpine secdb | ۳۳۷ | حکم بستهٔ Alpine | `raw/alpine` (۱۲-۲۲) |
| `almalinux_errata` | AlmaLinux errata | ۳۲۵ | حکم بستهٔ AlmaLinux | `raw/alma` (۱۲-۲۲) |
| `drupal_security` | مشاورهٔ Drupal | ۵۸۴ | مشاورهٔ رسمی محصول | `raw/vendor` (۱۱-۲۴) |
| `tomcat_security` | Apache Tomcat advisories | ۲۹۷ | مشاورهٔ رسمی محصول | `raw/vendor` |
| `apache_httpd_security` | Apache HTTPD advisories | ۲۵۵ | مشاورهٔ رسمی محصول (پیش‌نیاز پیکربندی) | `raw/vendor` |
| `jenkins_security` | Jenkins Security Advisories | ۱۹۲ | مشاورهٔ رسمی محصول | `raw/vendor` |
| `grafana_security` | Grafana security releases | ۱۴۸ | مشاورهٔ رسمی محصول | `raw/vendor` |
| `paloalto_security` | Palo Alto PSIRT | ۱۱۵ | مشاورهٔ رسمی PAN-OS | `raw/vendor` |
| `nginx_security` | nginx security advisories | ۷۸ | مشاورهٔ رسمی محصول | `raw/vendor` |
| `joomla_security` | Joomla security advisories | ۳۹ | مشاورهٔ رسمی محصول | `raw/vendor` |
| `openssh_security` | OpenSSH release notes | ۱۵ | نسخهٔ وصله‌شدهٔ OpenSSH | `raw/vendor` |
| `openssh_releasenotes` | OpenSSH release notes (بازه‌ها) | ۱۱ | تکمیل بازه‌های OpenSSH | `raw/vendor` |
| `fortiguard_psirt` | Fortinet PSIRT | ۱۵ | مشاورهٔ رسمی FortiOS | `raw/vendor` |
| `atlassian_security` | Atlassian security bulletins | ۲۱ | مشاورهٔ رسمی Confluence/Jira | `raw/atlassian` (۱۲-۲۲) |
| `github_ghsa` | GitHub Security Advisories | ۱۸۴ | بررسی متقابل برای محصولات متن‌باز | `raw/ghsa` (۱۱-۲۴) |
| `cert_eu` | CERT-EU / CERT-CC | ۱۷۱ | تحلیل مستقل و نکات پیکربندی | `raw/cert` (۱۲-۲۲) |

**پوشش منابع به تفکیک محصول (نکتهٔ مهم برای تفسیر نتایج):**
`gitlab` فقط از `nvd`+`cve_program` (به‌علاوهٔ چند رکورد CERT/KEV) آمده و منبع مستقل فروشنده ندارد؛ `wordpress` ترکیب `cve_program`+`nvd`+`ubuntu_tracker`+`debian_tracker` است (بازهم بدون منبع فروشنده)؛ `exchange` تقریباً فقط `nvd`+`cve_program`؛ `bigip` و `teamcity` و `netscaler` و `ivanti-ics` منبع فروشنده‌ای در ایندکس ندارند (CERT-EU پوشش نسبی می‌دهد)؛ `fortios` فقط ۱۵ رکورد `fortiguard_psirt` دارد (۲۵۸ رکورد CNA و ۲۴۳ NVD)؛ `confluence`/`jira` ۱۵ و ۶ رکورد `atlassian_security` دارند. `panos` با ۱۱۵ رکورد `paloalto_security` و `httpd`/`tomcat`/`jenkins`/`grafana`/`drupal`/`nginx`/`joomla`/`openssh` پوشش فروشندهٔ بهتری دارند.
`cisa_kev` فقط سیگنال ریسک است و هرگز پیش‌نیاز نمی‌سازد.
متادیتای بهره‌برداری (`exploit_available`) از `kb/collect_exploits.py` (ارجاعات NVD + نمایهٔ Metasploit) **فقط به‌عنوان متادیتا** به رکوردها اضافه می‌شود؛ هیچ کدی ذخیره یا اجرا نمی‌شود (۹۲۰ رکورد `exploit_available`).

## ۲. نحوهٔ یکی‌کردن رکوردها و سیاست تعارض

نگهداری در `kb/`: **ادغام در ایندکس انجام نمی‌شود.** هر (CVE × سند منبع) یک رکورد JSON و یک نقطهٔ Qdrant با `record_id = CVE::source::hash` و `point_id = UUID5(product_key::record_id)` است.

ادغام در زمان تحلیل، در `agent/search.py::_merge_payloads` + `core/kbmatch.py`:
- **منبع مبنا (`basis_source`)** از اولویت نوع منبع: `vendor_advisory > identifier_authority (CNA) > advisory_database > aggregator (NVD) > linux_distribution > cert > exploitation_catalog`.
- **بازهٔ نسخه:** اتحاد بازه‌های همهٔ منابع، هر بازه با منبعش؛ در اختلاف هر دو می‌مانند و `source_conflicts`/`contradictions` ثبت می‌شود.
- **شدت و CVSS:** از منبع مبنا؛ اگر نبود از معتبرترین منبع دارای مقدار.
- **حکم نسخه:** ابتدا حکم منبع مبنا (`version_verdicts` به ترتیب اولویت)؛ حکم توزیع‌محور (Ubuntu/Debian/RHEL/SUSE/…) فقط وقتی دارایی از همان خانواده باشد پذیرفته می‌شود. برای Ubuntu حکم بستهٔ `fixed/unaffected` بر نسخهٔ upstream مقدم است.
- **KEV/بهره‌برداری:** ترکیب OR، فقط در ریسک.
- تناقض‌ها بی‌صدا حذف نمی‌شوند؛ در گزارش (`contradictions` و `source_conflicts`) و UI دیده می‌شوند.

## ۳. نرمال‌سازی

نرمال‌سازی با **شش مجموعه قاعدهٔ regex/lookup** در `kb/normalize.py` (بدون مدل) انجام می‌شود و هر مقدار شناسهٔ قاعدهٔ سازنده را دارد (مثلاً `N3.r4_prior_to`). پوشش: تاریخ‌ها (N1)، نام بسته (N2)، بازهٔ نسخه (N3؛ `prior to X`، `>=a, <b`، `through`، `all/*` → `match_all`، مبهم با `confidence=low`)، CWE (N4)، بولی (N5: `Unknown` → `null` نه `false`)، نوع آسیب‌پذیری (N6: ۴۶ الگو + نگاشت CWE).
نرمال‌سازی **در حافظه و هنگام ایندکس** انجام می‌شود؛ فایل‌های رکورد دست‌نخورده می‌مانند. جزئیات کامل: `docs/INGEST.md`.

## ۴. واحد بخش‌بندی، اندازه، هم‌پوشانی و فراداده

- **واحد بخش‌بندی:** «یک رکورد = یک (CVE × سند منبع)» — نه پنجرهٔ لغزان. سند به بخش‌هایی (شرح، بازه‌ها، اصلاح، بهره‌برداری، ارجاعات) نگاشت می‌شود و از هر رکورد **دو متن مشتق‌شده** در `kb/texts.py` ساخته می‌شود.
- **هم‌پوشانی:** صفر (هر رکورد یک تکه است؛ ادغام در زمان تحلیل با `kbmatch` انجام می‌شود).
- **متن Dense:** اولویت‌بندی و تکرارزدایی‌شده؛ **سقف ۱٬۷۰۰ نویسه (≈۴۲۵ توکن، زیر پنجرهٔ ۵۱۲ توکنی BGE)**. در صورت عبور از سقف، خطوط کم‌اولویت **کامل** حذف می‌شوند (هیچ برشی وسط شناسه/نسخه نیست) و در پایان برش سخت روی ۱٬۷۰۰.
- **متن Sparse:** رشتهٔ غنی از شناسه‌ها (CVE، نسخه‌ها، CWE، بسته، tagها، نوع آسیب‌پذیری) برای BM25.
- **فراداده (payload) هر تکه:** هویت CVE و محصول (`cve_id`, `product_key`, `vendor`, `product`, `product_family`, `component`)، منبع (`source_name`, `source_type`, `source_url`, `document_id`, `document_title`, تاریخ‌های انتشار/به‌روزرسانی/دریافت)، شدت و CVSS و vector، بردار حمله و پیش‌نیازهای حمله، CWE و نوع آسیب‌پذیری، **بازه‌های ساختاریافته** (`affected_ranges`, `unaffected_ranges`, `fixed` …)، نام بسته، KEV/بهره‌برداری، ارجاعات، `raw_ref` (مسیر فایل رکورد)، قواعد نرمال‌سازی، `embed_version`. ایندکس‌های payload روی فیلدهای پرکاربرد (keyword/bool/float/date) ساخته شده‌اند (`kb/qdrant_store.ensure_collection`).

## ۵. آمار پایگاه دانش (۲۱٬۲۹۳ تکه)

**توزیع اندازهٔ متن Dense (نویسه، همان متنی که embed می‌شود):**

| کمینه | صدک ۲۵ | میانه | صدک ۷۵ | صدک ۹۵ | بیشینه | میانگین | در سقف ۱۷۰۰ |
|---:|---:|---:|---:|---:|---:|---:|---:|
| ۲۷ | ۲۹۲ | ۵۱۱ | ۷۰۲ | ۱٬۳۲۷ | ۱٬۷۰۰ | ۵۴۸٫۷ | ۲۴۷ تکه (۱٫۲٪) |

**متن Sparse:** کمینه ۲۶ · میانه ۱۹۹ · صدک ۹۵ ۶۵۹ · بیشینه ۱۸٬۴۳۴ · میانگین ۲۵۹٫۴ نویسه.

**به تفکیک محصول (تکه):** unmapped 3,416 · gitlab 3,005 · httpd 2,300 · tomcat 1,493 · wordpress 1,209 · drupal 1,189 · grafana 1,166 · bigip 1,050 · joomla 997 · jenkins 899 · openssh 805 · nginx 693 · panos 611 · teamcity 566 · fortios 544 · exchange 361 · ivanti-ics 301 · jira 289 · confluence 138 · netscaler 133 · activemq 128.

**شدت ثبت‌شده در رکوردها:** `none` (بدون مقدار) 10,378 · MEDIUM 5,221 · HIGH 4,046 · CRITICAL 911 · LOW 735 · NONE 2.
**زمان انتشار:** از 2000-09-01 تا 2026-12-16. **۸٬۴۲۶ CVE یکتا.**

## ۶. شکاف‌ها و محدودیت‌های شناخته‌شده

- **۴۰٫۶٪ رکوردها (۸٬۶۳۶) بازهٔ نسخهٔ ماشین‌خوان ندارند:** بیشترشان `cisa_kev` ۱٬۸۰۲، `ubuntu_tracker` ۱٬۲۵۶، `debian_tracker` ۱٬۰۹۱، `redhat_security` ۸۵۷، `suse_security` ۷۱۱، `drupal_security` ۵۸۳، `amazon_linux` ۳۶۴، `alpine_secdb` ۳۳۷. این CVEها در تطبیق خالص نسخه فقط می‌توانند «نامشخص» باشند (مگر با پیش‌نیاز/مشاهده یا حکم بستهٔ توزیع). فقط ۱۲٬۶۵۷ رکورد بازهٔ `affected` دارند.
- **۲٬۵۲۲ رکورد شرح متنی ندارند** (بیشتر ردیف‌های توزیع و KEV) و ۱۰٬۳۸۰ رکورد شدت/CVSS ندارند؛ در این موارد `risk` از سایر منابع همان CVE یا مقدار پیش‌فرض گرفته می‌شود.
- **پوشش فروشنده ناهمگون است:** FortiOS (۱۵ رکورد `fortiguard_psirt`) و Atlassian (۲۱ رکورد `atlassian_security`) مشاورهٔ مستقیم بسیار کم دارند؛ GitLab و WordPress منبع مستقل فروشنده ندارند (بخش ۱).
- **تازگی داده:** برشی از ۲۲ نوامبر تا ۲۳ دسامبر ۲۰۲۶؛ بازیابی زندهٔ وب در دامنه نیست. خروجی‌های جدیدتر از این تاریخ در KB نیستند.
- **`unmapped` (۳٬۴۱۶ تکه):** رکوردهایی که انتساب محصول قطعی نبوده حفظ شده‌اند و محصولی به آن‌ها حدس زده نشده؛ به همین دلیل در جستجوهای محصول‌محور معمولاً نمی‌آیند.
- **یک رکورد = یک متن:** سندهای خیلی طولانی با حذف خطوط کم‌اولویت به ۱٬۷۰۰ نویسه می‌رسند؛ جزئیاتِ حذف‌شده در `raw_ref` روی دیسک باقی است.

## ۷. بازتولید

```powershell
# ۱) دریافت خام (شبکه) و ساخت رکوردها (یا: docker compose --profile collect run --rm collect)
python -m kb.collect_nvd; python -m kb.collect_kev; python -m kb.collect_ubuntu
python -m kb.build_records
python -m kb.collect_cveorg; python -m kb.collect_ghsa; python -m kb.collect_gitlab
python -m kb.collect_vendor; python -m kb.collect_advisories; python -m kb.collect_cert
python -m kb.collect_distros; python -m kb.collect_exploits

# ۲) ایندکس در Qdrant (idempotent و قابل ادامه؛ پیشرفت در data/ingest_status.json)
python -m kb.ingest_qdrant

# ۳) آمار همین سند
python tools\kb_stats.py        # -> data/kb_stats.json
```

دادهٔ کامل (~۶۴۰ مگابایت خام در ۱۲٬۶۲۴ فایل + ~۴۴۰ مگابایت رکورد نرمال‌شده در ۲۱٬۳۳۵ فایل + ~۲۶۰ مگابایت مدل/کش embedding؛ جمعاً ~۱٫۳ گیگابایت) و ذخیره‌ساز Qdrant در Git نیستند. برش ثابت `data/samples/` (شکل خام NVD/Ubuntu/KEV، رکورد نرمال‌شده و متن واقعی چند تکه) به همراه جمع‌آوری‌کننده‌ها و اسکریپت‌های مخزن، ساخت مجموعه با هویت محتوایی و `point_id` ثابت UUID5 را بازتولیدپذیر می‌کند.
