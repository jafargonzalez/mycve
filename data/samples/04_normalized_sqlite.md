# Normalized records — what the matching engine uses (kb.sqlite3)


Stats:
{"cves": 2280, "docs": 1762, "chunks": 3130, "distro_status": 49033, "pages": 0, "emb": 565, "kev": 1772, "no_ranges": 1772, "chunk_len_avg": 895.2105431309905}

---

## CVE-2021-41773

- product_key: `httpd`
- cvss: 9.8
- kev: 0
- sources: ["KEV", "NVD"]
- description: A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these ali

**parsed ranges (cpe_matches):**

```json
[
 {
  "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "apache",
  "product": "http_server",
  "version": "2.4.49"
 },
 {
  "criteria": "cpe:2.3:o:fedoraproject:fedora:34:*:*:*:*:*:*:*",
  "part": "o",
  "vendor": "fedoraproject",
  "product": "fedora",
  "version": "34"
 },
 {
  "criteria": "cpe:2.3:o:fedoraproject:fedora:35:*:*:*:*:*:*:*",
  "part": "o",
  "vendor": "fedoraproject",
  "product": "fedora",
  "version": "35"
 },
 {
  "criteria": "cpe:2.3:a:oracle:instantis_enterprisetrack:17.1:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "oracle",
  "product": "instantis_enterprisetrack",
  "version": "17.1"
 },
 {
  "criteria": "cpe:2.3:a:oracle:instantis_enterprisetrack:17.2:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "oracle",
  "product": "instantis_enterprisetrack",
  "version": "17.2"
 },
 {
  "criteria": "cpe:2.3:a:oracle:instantis_enterprisetrack:17.3:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "oracle",
  "product": "instantis_enterprisetrack",
  "version": "17.3"
 },
 {
  "criteria": "cpe:2.3:a:netapp:cloud_backup:-:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "netapp",
  "product": "cloud_backup",
  "version": null
 }
]
```

**ubuntu distro_status (jammy/focal/noble):**

- focal / apache2: **not-affected** fixed=`-`
- jammy / apache2: **not-affected** fixed=`-`

---

## CVE-2022-26134

- product_key: `confluence`
- cvss: 9.8
- kev: 0
- sources: ["KEV", "NVD"]
- description: In affected versions of Confluence Server and Data Center, an OGNL injection vulnerability exists that would allow an unauthenticated attacker to execute arbitrary code on a Confluence Server or Data Center instance. The affected versions are from 1.3.0 before 7.4.17, from 7.13.0 before 7.13.7, from 7.14.0 before 7.14.3, from 7.15.0 before 7.15.2, from 7.16.0 before 7.16.4, from 7.17.0 before 7.17

**parsed ranges (cpe_matches):**

```json
[
 {
  "criteria": "cpe:2.3:a:atlassian:confluence_data_center:*:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "atlassian",
  "product": "confluence_data_center",
  "version": null,
  "versionStartIncluding": "1.3",
  "versionEndExcluding": "7.4.17"
 },
 {
  "criteria": "cpe:2.3:a:atlassian:confluence_data_center:*:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "atlassian",
  "product": "confluence_data_center",
  "version": null,
  "versionStartIncluding": "7.13.0",
  "versionEndExcluding": "7.13.7"
 },
 {
  "criteria": "cpe:2.3:a:atlassian:confluence_data_center:*:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "atlassian",
  "product": "confluence_data_center",
  "version": null,
  "versionStartIncluding": "7.14.0",
  "versionEndExcluding": "7.14.3"
 },
 {
  "criteria": "cpe:2.3:a:atlassian:confluence_data_center:*:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "atlassian",
  "product": "confluence_data_center",
  "version": null,
  "versionStartIncluding": "7.15.0",
  "versionEndExcluding": "7.15.2"
 },
 {
  "criteria": "cpe:2.3:a:atlassian:confluence_data_center:*:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "atlassian",
  "product": "confluence_data_center",
  "version": null,
  "versionStartIncluding": "7.16.0",
  "versionEndExcluding": "7.16.4"
 },
 {
  "criteria": "cpe:2.3:a:atlassian:confluence_data_center:*:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "atlassian",
  "product": "confluence_data_center",
  "version": null,
  "versionStartIncluding": "7.17.0",
  "versionEndExcluding": "7.17.4"
 },
 {
  "criteria": "cpe:2.3:a:atlassian:confluence_data_center:7.18.0:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "atlassian",
  "product": "confluence_data_center",
  "version": "7.18.0"
 },
 {
  "criteria": "cpe:2.3:a:atlassian:confluence_server:*:*:*:*:*:*:*:*",
  "part": "a",
  "vendor": "atlassian",
  "product": "confluence_server",
  "version": null,
  "versionStartIncluding": "1.3",
  "versionEndExcluding": "7.4.17"
 },
 {
  "criteria": "cpe:2.3:a:atlassian:confluence_server:*:*:*
... (truncated)
```

---

## CVE-2024-6387

- product_key: `openssh`
- cvss: 8.1
- kev: 0
- sources: ["NVD"]
- description: A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.

**parsed ranges (cpe_matches):**

```json
[
 {
  "criteria": "cpe:2.3:o:sonicwall:sma_6200_firmware:-:*:*:*:*:*:*:*",
  "part": "o",
  "vendor": "sonicwall",
  "product": "sma_6200_firmware",
  "version": null
 },
 {
  "criteria": "cpe:2.3:o:sonicwall:sma_7200_firmware:-:*:*:*:*:*:*:*",
  "part": "o",
  "vendor": "sonicwall",
  "product": "sma_7200_firmware",
  "version": null
 },
 {
  "criteria": "cpe:2.3:o:arista:eos:*:*:*:*:*:*:*:*",
  "part": "o",
  "vendor": "arista",
  "product": "eos",
  "version": null,
  "versionStartIncluding": "4.32.0",
  "versionEndIncluding": "4.32.1f"
 },
 {
  "criteria": "cpe:2.3:o:canonical:ubuntu_linux:23.10:*:*:*:*:*:*:*",
  "part": "o",
  "vendor": "canonical",
  "product": "ubuntu_linux",
  "version": "23.10"
 },
 {
  "criteria": "cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:lts:*:*:*",
  "part": "o",
  "vendor": "canonical",
  "product": "ubuntu_linux",
  "version": "24.04"
 },
 {
  "criteria": "cpe:2.3:o:almalinux:almalinux:9.0:-:*:*:*:*:*:*",
  "part": "o",
  "vendor": "almalinux",
  "product": "almalinux",
  "version": "9.0"
 },
 {
  "criteria": "cpe:2.3:o:sonicwall:sma_6210_firmware:-:*:*:*:*:*:*:*",
  "part": "o",
  "vendor": "sonicwall",
  "product": "sma_6210_firmware",
  "version": null
 },
 {
  "criteria": "cpe:2.3:o:sonicwall:sma_7210_firmware:-:*:*:*:*:*:*:*",
  "part": "o",
  "vendor": "sonicwall",
  "product": "sma_7210_firmware",
  "version": null
 },
 {
  "criteria": "cpe:2.3:o:sonicwall:sma_8200v_firmware:-:*:*:*:*:*:*:*",
  "part": "o",
  "vendor": "sonicwall",
  "product": "sma_8200v_firmware",
  "version": null
 },
 {
  "criteria": "cpe:2.3:o:sonicwall:sra_ex_7000_firmware:-:*:*:*:*:*:*:*",
  "part": "o",
  "vendor": "sonicwall",
  "product": "sra_ex_7000_firmware",
  "version": null
 },
 {
  "criteria": "cpe:2.3:o:netapp:a1k_firmware:-:*:*:*:*:*:*:*",
  "part": "o",
  "vendor": "netapp",
  "product": "a1k_firmware",
  "version": null
 },
 {
  "criteria": "cpe:2.3:o:netapp:a70_firmware:-:*:*:*:*:*:*:*",
  "part": "o",
  "vendor": "netapp",
  "product"
... (truncated)
```

**ubuntu distro_status (jammy/focal/noble):**

- focal / openssh: **not-affected** fixed=`-`
- focal / openssh-ssh1: **not-affected** fixed=`-`
- jammy / openssh: **released** fixed=`1:8.9p1-3ubuntu0.10`
- jammy / openssh-ssh1: **not-affected** fixed=`-`
- noble / openssh: **released** fixed=`1:9.6p1-3ubuntu13.3`
- noble / openssh-ssh1: **not-affected** fixed=`-`
