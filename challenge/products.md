# محصولات دامنه

این ۲۰ محصول دامنه‌ی چالش‌اند. سناریوهای توسعه و آزمون مخفی فقط از همین‌ها استفاده می‌کنند. CVEهای **۲۰۱۸ تا امروز** این محصولات در دامنه‌اند. فقط خود محصول حساب است؛ افزونه‌ها، تم‌ها و ماژول‌های جانبی شخص ثالث (مثلاً افزونه‌های WordPress) خارج از دامنه‌اند.

ستون «نشانه‌های رایج» فقط برای آشنایی است: هر نشانه‌ای می‌تواند پاک، جعل یا پشت پروکسی پنهان شده باشد، و تشخیص درست بخشی از چالش است.

| # | محصول | نام‌های دیگر | نشانه‌های رایج در ورودی |
| --- | --- | --- | --- |
| 1 | OpenSSH | sshd، openssh-server | بنر `SSH-2.0-OpenSSH_…`، گاهی با پسوند نسخه‌ی بسته‌ی توزیع |
| 2 | Apache HTTP Server | httpd، apache2 | هدر `Server: Apache/…` |
| 3 | nginx | F5 NGINX، NGINX Open Source | هدر `Server: nginx/…` |
| 4 | Apache Tomcat | Tomcat، Catalina، Coyote | صفحه‌ی خطای پیش‌فرض با نسخه، `/manager/html` |
| 5 | Atlassian Confluence (Server / Data Center) | Confluence | پاورقی `Powered by Atlassian Confluence …`، پورت ۸۰۹۰ |
| 6 | Atlassian Jira (Software / Service Management، Server / Data Center) | Jira | پاورقی صفحه، پورت ۸۰۸۰ |
| 7 | Jenkins | Hudson (نام قدیمی) | هدر `X-Jenkins`، پورت ۸۰۸۰ |
| 8 | GitLab CE / EE (خودمیزبان) | GitLab Self-Managed | صفحه‌ی ورود، صفحه‌ی Help بعد از ورود |
| 9 | JetBrains TeamCity On-Premises | TeamCity | پاورقی صفحه‌ی ورود، پورت ۸۱۱۱ |
| 10 | Grafana | Grafana OSS / Enterprise | صفحه‌ی ورود، `/api/health` |
| 11 | Apache ActiveMQ (Classic) | ActiveMQ | کنسول وب روی ۸۱۶۱، OpenWire روی ۶۱۶۱۶ |
| 12 | Fortinet FortiOS | FortiGate، FortiGate SSL-VPN | مسیر `/remote/login` |
| 13 | NetScaler ADC و NetScaler Gateway | Citrix ADC، Citrix Gateway | مسیر `/logon/LogonPoint/` |
| 14 | Ivanti Connect Secure | Pulse Connect Secure | مسیرهای `/dana-na/` |
| 15 | Palo Alto Networks PAN-OS (GlobalProtect) | GlobalProtect Portal / Gateway | مسیر `/global-protect/login.esp` |
| 16 | F5 BIG-IP | BIG-IP LTM / APM، TMUI | مسیر `/tmui/login.jsp` |
| 17 | WordPress (هسته) | WP | `/wp-login.php`، تگ meta generator |
| 18 | Drupal (هسته) | Drupal core | هدر `X-Generator: Drupal …` |
| 19 | Joomla! (هسته) | Joomla | مسیر `/administrator/` |
| 20 | Microsoft Exchange Server | Exchange، OWA | مسیر `/owa/`، هدر `X-OWA-Version` |
