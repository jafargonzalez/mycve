# Chunking of the current KB (one chunk = one CVE x source record, 1,700-char dense budget)

Each point below is one record of `data/vulnerability_dataset/<product>/*.json`:
the exact Dense text that is embedded with `BAAI/bge-small-en-v1.5` (capped at 1,700 chars,
whole low-priority lines dropped, never a mid-identifier cut) plus the chunk metadata.
No overlap: one record = one chunk; sources are merged only at analysis time.

## CVE-2024-6387 — product folder `openssh`
### `openssh:CVE-2024-6387::almalinux_errata::fde440f1` [almalinux_errata] — dense text 783 chars

```text
CVE-2024-6387 | AlmaLinux OpenSSH
OpenSSH is an SSH protocol implementation supported by a number of Linux, UNIX, and similar operating systems. It includes the core files necessary for both the OpenSSH client and server. Security Fix(es): * openssh: Possible remote code execution due to a race condition in signal handling (CVE-2024-6387) For more details about the security issue(s), including the impact, a CVSS score, acknowledgments, and other related information, refer to the CVE page(s) listed in the References section.
Important: openssh security update
Vulnerability type: Race Condition
Severity: HIGH
Fixed in: openssh-keycat 8.7p1-38.el9_4.1; openssh-clients 8.7p1-38.el9_4.1; openssh 8.7p1-38.el9_4.1; openssh-askpass 8.7p1-38.el9_4.1; openssh-server 8.7p1-38.el9_4.1
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2024-6387",
 "product_key": "openssh",
 "source_name": "almalinux_errata",
 "source_type": "linux_distribution",
 "source_url": "https://errata.almalinux.org/9/ALSA-2024-4312.html",
 "severity": "HIGH",
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "openssh/CVE-2024-6387__openssh__almalinux_errata.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2024-6387::almalinux_errata::fde440f1"
}
```

### `openssh:CVE-2024-6387::alpine_secdb::ffdf7da4` [alpine_secdb] — dense text 140 chars

```text
CVE-2024-6387 | Alpine Linux OpenSSH
Fixed in: openssh 9.1_p1-r6; openssh 9.3_p2-r2; openssh 9.6_p1-r1; openssh 9.7_p1-r4; openssh 9.8_p1-r0
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2024-6387",
 "product_key": "openssh",
 "source_name": "alpine_secdb",
 "source_type": "linux_distribution",
 "source_url": "https://secdb.alpinelinux.org/",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "openssh/CVE-2024-6387__openssh__alpine_secdb.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2024-6387::alpine_secdb::ffdf7da4"
}
```

### `openssh:CVE-2024-6387::amazon_linux::61ddef35` [amazon_linux] — dense text 213 chars

```text
CVE-2024-6387 | Amazon Web Services OpenSSH
Severity: HIGH
Fixed in: openssh-server 8.7p1-8.amzn2023.0.11; openssh-keycat 8.7p1-8.amzn2023.0.11; openssh 8.7p1-8.amzn2023.0.11; openssh-clients 8.7p1-8.amzn2023.0.11
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2024-6387",
 "product_key": "openssh",
 "source_name": "amazon_linux",
 "source_type": "linux_distribution",
 "source_url": "https://alas.aws.amazon.com/AL2023/ALAS2023-2024-649.html",
 "severity": "HIGH",
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "openssh/CVE-2024-6387__openssh__amazon_linux.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2024-6387::amazon_linux::61ddef35"
}
```

### `openssh:CVE-2024-6387::cert_eu::3375d96f` [cert_eu] — dense text 1699 chars

```text
CVE-2024-6387
TLR 10 Years Vacancies Hall of fame IICB Contact us Security Advisory 2024-066 Home Security Advisories Release Date: 09-07-2024 15:35:08 A A A A Critical Vulnerability in OpenSSH Download Download PDF MD5 SHA-1 SHA-256 SHA-512 Download MARKDOWN Download JSON History: 01/07/2024 --- v1.0 -- Initial publication 09/07/2024 --- v1.1 -- Update regarding CISCO advisory Summary On July 1, 2024, a new OpenSSH unauthenticated remote code execution (RCE) vulnerability dubbed regreSSHion was reported, affecting glibc-based Linux systems. This vulnerability, identified as CVE-2024-6387 , allows remote attackers to execute arbitrary code as root due to a signal handler race condition in sshd [1]. Technical Details This vulnerability, if exploited, could lead to full-system compromise, where an attacker can execute arbitrary code with the highest privileges, resulting in a complete system takeover, installation of malware, data manipulation, and the creation of backdoors for persistent access. It could facilitate network propagation, allowing attackers to use a compromised system as a foothold to traverse and exploit other vulnerable systems within the organisation [2]. Affected Products The regreSSHion flaw impacts OpenSSH servers on Linux from version 8.5p1 up to, but not including 9.8p1 [1]. Versions 4.4p1 up to, but not including 8.5p1 are not vulnerable to CVE-2024-6387 thanks to a patch for CVE-2006-5051, which secured a previously unsafe function [1]. Versions older than 4.4p1 are vulnerable to regreSSHion unless they are patched for CVE-2006-5051 and CVE-2008-4109. OpenBSD systems are not impacted by this flaw thanks to a secure mechanism introduced back in 2001
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2024-6387",
 "product_key": "openssh",
 "source_name": "cert_eu",
 "source_type": "cert",
 "source_url": "https://www.cert.europa.eu/publications/security-advisories/2024-066/",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "openssh/CVE-2024-6387__openssh__cert_eu.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2024-6387::cert_eu::3375d96f"
}
```

### `openssh:CVE-2024-6387::cve_program::0179b85c` [cve_program] — dense text 789 chars

```text
CVE-2024-6387 | OpenSSH OpenSSH
A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.
Vulnerability type: Race Condition
Severity: HIGH CVSS 8.1 (3.1)
CVSS vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H
Affected versions: >=8.5p1 <=9.7p1
Workarounds: The below process can protect against a Remote Code Execution attack by disabling the LoginGraceTime parameter on Red Hat Enterprise Linux 9. However, the sshd server is still vulnerable to a Denial of Service if an attacker exhausts all the connections. 1) As root user, open the /etc/ssh/sshd_confi
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2024-6387",
 "product_key": "openssh",
 "source_name": "cve_program",
 "source_type": "identifier_authority",
 "source_url": "https://www.cve.org/CVERecord?id=CVE-2024-6387",
 "severity": "HIGH",
 "cvss_score": 8.1,
 "published_at": null,
 "affected_ranges": [
  {
   "raw": "8.5p1 9.7p1",
   "status": "affected",
   "platform": null,
   "package": null,
   "cpe_product": null,
   "version_start": "8.5p1",
   "version_start_inclusive": true,
   "version_end": "9.7p1",
   "version_end_inclusive": true,
   "match_all": false,
   "rule": "start:N3.r11_bare|end:N3.r11_bare",
   "confidence": "high"
  }
 ],
 "n_affected_ranges": 1,
 "kev": false,
 "raw_ref": "openssh/CVE-2024-6387__openssh__cve_program.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2024-6387::cve_program::0179b85c"
}
```

### `openssh:CVE-2024-6387::debian_tracker::37b8c81f` [debian_tracker] — dense text 426 chars

```text
CVE-2024-6387 | Debian OpenSSH
A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.
Debian scope: local
Vulnerability type: Race Condition
Fixed in: openssh 1:9.2p1-2+deb12u3; openssh 1:9.7p1-7
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2024-6387",
 "product_key": "openssh",
 "source_name": "debian_tracker",
 "source_type": "linux_distribution",
 "source_url": "https://security-tracker.debian.org/tracker/CVE-2024-6387",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "openssh/CVE-2024-6387__openssh__debian_tracker.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2024-6387::debian_tracker::37b8c81f"
}
```

### `openssh:CVE-2024-6387::nvd::ecf8bdb1` [nvd] — dense text 1093 chars

```text
CVE-2024-6387 | OpenSSH OpenSSH
A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.
Vulnerability type: Race Condition
Weakness: CWE-362, CWE-364
Severity: HIGH CVSS 8.1 (3.1)
CVSS vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H
Attack: vector: N, complexity: H, privileges required: N, user interaction: N, scope: U
Impact: confidentiality impact: H; integrity impact: H; availability impact: H
Affected versions: >=4.32.0 <=4.32.1f; >=23.10 <=23.10; >=24.04 <=24.04; >=9.0 <=9.0; >=12.0 <12.7.6; >=13.0 <13.6.8; >=14.0 <14.6; <4.4; >=8.6 <=9.8; >=4.4 <=4.4; >=8.5 <=8.5; >=8.6 <=8.6; >=4.0 <=4.0; >=9.4 <=9.4; >=9.0_aarch64 <=9.0_aarch64; >=9.4_aarch64 <=9.4_aarch64; >=9.0_s390x <=9.0_s390x; >=9.4_s390x <=9.4_s390x; >=9.0_ppc64le <=9.0_ppc64le; >=9.4_ppc64le <=9.4_ppc64le; >=6.0 <=6.0; >=12.0 <=12.0; >=22.04 <
Exploitation: public exploit available
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2024-6387",
 "product_key": "openssh",
 "source_name": "nvd",
 "source_type": "aggregator",
 "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
 "severity": "HIGH",
 "cvss_score": 8.1,
 "published_at": null,
 "affected_ranges": [
  {
   "raw": "cpe:2.3:o:sonicwall:sma_6200_firmware:-:*:*:*:*:*:*:*",
   "version_start": null,
   "version_start_inclusive": false,
   "version_end": null,
   "version_end_inclusive": false,
   "match_all": true,
   "platform": null,
   "package": null,
   "rule": "N3.r0_match_all",
   "confidence": "high",
   "status": "affected",
   "cpe_product": "sma_6200_firmware"
  },
  {
   "raw": "cpe:2.3:o:sonicwall:sma_7200_firmware:-:*:*:*:*:*:*:*",
   "version_start": null,
   "version_start_inclusive": false,
   "version_end": null,
   "version_end_inclusive": false,
   "match_all": true,
   "platform": null,
   "package": null,
   "rule": "N3.r0_match_all",
   "confidence": "high",
   "status": "affected",
   "cpe_product": "sma_7200_firmware"
  },
  {
   "raw": "4.32.0 4.32.1f",
   "status": "affected",
   "platform": null,
   "package": null,
   "cpe_product": "eos",
   "version_start": "4.32.0",
   "version_start_inclusive": true,
   "version_end": "4.32.1f",
   "version_end_inclusive": true,
   "match_all": false,
   "rule": "start:N3.r11_bare|end:N3.r11_bare",
   "confidence": "high"
  }
 ],
 "n_affected_ranges": 92,
 "kev": false,
 "raw_ref": "openssh/CVE-2024-6387__openssh__nvd.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2024-6387::nvd::ecf8bdb1"
}
```

### `openssh:CVE-2024-6387::openssh_security::da4985a7` [openssh_security] — dense text 48 chars

```text
CVE-2024-6387 | OpenSSH OpenSSH
( CVE-2024-6387)
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2024-6387",
 "product_key": "openssh",
 "source_name": "openssh_security",
 "source_type": "vendor_advisory",
 "source_url": "https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "openssh/CVE-2024-6387__openssh__openssh_security.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2024-6387::openssh_security::da4985a7"
}
```

### `openssh:CVE-2024-6387::redhat_security::6e5a8ab7` [redhat_security] — dense text 1647 chars

```text
CVE-2024-6387 | Red Hat OpenSSH
A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.
openssh: regreSSHion - race condition in SSH allows RCE/DoS
Vulnerability type: OS Command Injection, DoS, Race Condition
Weakness: CWE-364
Severity: HIGH CVSS 8.1 (3.1)
CVSS vector: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H
Prerequisites: Red Hat rates the severity of this flaw as Important for both Red Hat Enterprise Linux (RHEL) and OpenShift Container Platform (OCP). The most significant risk is Remote Code Execution, however this outcome requires significant resources to exploit. If mitigations are put in place, the consequences of exploitation are reduced. An attacker would then only be able to impact availability of the OpenSSH service. The main factor preventing a higher impact rating is an unpredictable race condition. All actively supported versions of RHEL (and by extension OCP) have ExecShield (aka ASLR) enabled by default and utilize NX technology, reducing reliability of the attack. Attackers are forced to retry the attack thousands of times. This generates significant noise providing defenders with an opportunity to detect and disrupt potential attacks. RHEL 9 is the only affected version. RHEL 6, 7, and 8 all utilize an older version of OpenSSH which was never affected by this vulnerability. The affected
Fixed in: openssh 8.7p1-38.el9_4.1; openssh 8.7p1-12.el9_0.1; openssh 8.7p1-30.el9_2.4
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2024-6387",
 "product_key": "openssh",
 "source_name": "redhat_security",
 "source_type": "linux_distribution",
 "source_url": "https://access.redhat.com/security/cve/CVE-2024-6387",
 "severity": "HIGH",
 "cvss_score": 8.1,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "openssh/CVE-2024-6387__openssh__redhat_security.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2024-6387::redhat_security::6e5a8ab7"
}
```

### `openssh:CVE-2024-6387::suse_security::18fc6e34` [suse_security] — dense text 690 chars

```text
CVE-2024-6387 | SUSE OpenSSH
A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.
Vulnerability type: Race Condition
Severity: HIGH CVSS 8.1 (2.0)
Fixed in: openssh-clients 9.6p1-150600.6.3.1; openssh-common 9.6p1-150600.6.3.1; openssh 9.6p1-150600.6.3.1; openssh-server 9.6p1-150600.6.3.1; openssh-fips 9.6p1-150600.6.3.1; openssh 9.6p1-2.1; openssh-clients 9.6p1-2.1; openssh-common 9.6p1-2.1; openssh-server 9.6p1-2.1; openssh-server-config-disallow-root
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2024-6387",
 "product_key": "openssh",
 "source_name": "suse_security",
 "source_type": "linux_distribution",
 "source_url": "https://www.suse.com/security/cve/CVE-2024-6387.html",
 "severity": "HIGH",
 "cvss_score": 8.1,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "openssh/CVE-2024-6387__openssh__suse_security.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2024-6387::suse_security::18fc6e34"
}
```

### `openssh:CVE-2024-6387::ubuntu_tracker::c2ad90f0` [ubuntu_tracker] — dense text 481 chars

```text
CVE-2024-6387 | Ubuntu (backport packaging) Ubuntu
A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.
Vulnerability type: Race Condition
Fixed in: openssh 1:8.9p1-3ubuntu0.10; openssh 1:9.3p1-1ubuntu3.6; openssh 1:9.6p1-3ubuntu13.3; openssh 9.8p1
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2024-6387",
 "product_key": "openssh",
 "source_name": "ubuntu_tracker",
 "source_type": "linux_distribution",
 "source_url": "https://ubuntu.com/security/CVE-2024-6387",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "openssh/CVE-2024-6387__openssh__ubuntu_tracker.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2024-6387::ubuntu_tracker::c2ad90f0"
}
```

## CVE-2021-41773 — product folder `httpd`
### `httpd:CVE-2021-41773::alpine_secdb::ffdf7da4` [alpine_secdb] — dense text 76 chars

```text
CVE-2021-41773 | Alpine Linux Apache HTTP Server
Fixed in: apache2 2.4.50-r0
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2021-41773",
 "product_key": "httpd",
 "source_name": "alpine_secdb",
 "source_type": "linux_distribution",
 "source_url": "https://secdb.alpinelinux.org/",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "httpd/CVE-2021-41773__httpd__alpine_secdb.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2021-41773::alpine_secdb::ffdf7da4"
}
```

### `httpd:CVE-2021-41773::amazon_linux::9c69325d` [amazon_linux] — dense text 219 chars

```text
CVE-2021-41773 | Amazon Web Services Apache HTTP Server
Severity: HIGH
Fixed in: httpd 2.4.51-1.amzn2; httpd-devel 2.4.51-1.amzn2; httpd-tools 2.4.51-1.amzn2; httpd-manual 2.4.51-1.amzn2; httpd-filesystem 2.4.51-1.amzn2
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2021-41773",
 "product_key": "httpd",
 "source_name": "amazon_linux",
 "source_type": "linux_distribution",
 "source_url": "https://alas.aws.amazon.com/AL2/ALAS2-2021-1716.html",
 "severity": "HIGH",
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "httpd/CVE-2021-41773__httpd__amazon_linux.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2021-41773::amazon_linux::9c69325d"
}
```

### `httpd:CVE-2021-41773::apache_httpd_security::6d11c95b` [apache_httpd_security] — dense text 70 chars

```text
CVE-2021-41773 | Apache Apache HTTP Server
(critical): CVE-2021-41773)
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2021-41773",
 "product_key": "httpd",
 "source_name": "apache_httpd_security",
 "source_type": "vendor_advisory",
 "source_url": "https://httpd.apache.org/security/vulnerabilities_24.html",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "httpd/CVE-2021-41773__httpd__apache_httpd_security.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2021-41773::apache_httpd_security::6d11c95b"
}
```

### `httpd:CVE-2021-41773::cert_eu::828daf26` [cert_eu] — dense text 1700 chars

```text
CVE-2021-41773
TLR 10 Years Vacancies Hall of fame IICB Contact us Security Advisory 2021-054 Home Security Advisories Release Date: 06-10-2021 08:08:00 A A A A UPDATE: Vulnerabilities in Apache HTTP Server Download Download PDF MD5 SHA-1 SHA-256 SHA-512 Download MARKDOWN Download JSON History: 06/10/2021 --- v1.0 -- Initial publication 07/10/2021 --- v1.1 -- Update mod-cgi 08/10/2021 --- v1.2 -- Update incomplete fix Summary On October 4, Apache released updates to address a couple of security vulnerabilities [1]. One of the vulnerabilities, the CVE-2021-41773 , is actively exploited in the wild. This vulnerability allows a remote attacker to perform directory traversal attacks [2]. Additionally, this flaw could be leveraged by attackers to execute arbitrary code [3,4]. On October 8, Apache released version 2.4.51 after discovering that the previous fix for the CVE-2021-41773 was incomplete [5]. This new flaw is tracked as CVE-2021-42013 . Technical details The vulnerabilities exist due to input validation error when processing directory traversal sequences. A remote attacker can send a specially crafted HTTP request to map URLs to files outside the expected document root. If files outside of the document root are not protected by the require all denied option, these requests can succeed. Additionally, these flaws could leak the source of interpreted files like CGI scripts. The flaws can also be used to execute arbitrary code [3,4] when: mod-cgi is enabled, require all denied option is not set for directories outside of the document root. While it is not proven that other modules, like mod-php , might be used to execute arbitrary code, they should be considered at risk [
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2021-41773",
 "product_key": "httpd",
 "source_name": "cert_eu",
 "source_type": "cert",
 "source_url": "https://www.cert.europa.eu/publications/security-advisories/2021-054/",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "httpd/CVE-2021-41773__httpd__cert_eu.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2021-41773::cert_eu::828daf26"
}
```

### `httpd:CVE-2021-41773::cisa_kev::7947132c` [cisa_kev] — dense text 146 chars

```text
CVE-2021-41773 | Apache HTTP Server
Vulnerability type: Path Traversal
Exploitation: known exploited in the wild (CISA KEV); ransomware use: Known
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2021-41773",
 "product_key": "httpd",
 "source_name": "cisa_kev",
 "source_type": "exploitation_catalog",
 "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": true,
 "raw_ref": "httpd/CVE-2021-41773__httpd__cisa_kev.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2021-41773::cisa_kev::7947132c"
}
```

### `httpd:CVE-2021-41773::cve_program::6be926f7` [cve_program] — dense text 821 chars

```text
CVE-2021-41773 | Apache Apache HTTP Server
A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.
Vulnerability type: Path Traversal
Weakness: CWE-22
Affected versions: <2.4 (Apache Software Foundation:Apache HTTP Server)
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2021-41773",
 "product_key": "httpd",
 "source_name": "cve_program",
 "source_type": "identifier_authority",
 "source_url": "https://www.cve.org/CVERecord?id=CVE-2021-41773",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [
  {
   "raw": "2.4",
   "status": "affected",
   "platform": null,
   "package": "Apache Software Foundation:Apache HTTP Server",
   "cpe_product": null,
   "version_start": null,
   "version_start_inclusive": false,
   "version_end": "2.4",
   "version_end_inclusive": false,
   "match_all": false,
   "rule": "start:N3.r0_absent|end:N3.r11_bare",
   "confidence": "high"
  }
 ],
 "n_affected_ranges": 1,
 "kev": false,
 "raw_ref": "httpd/CVE-2021-41773__httpd__cve_program.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2021-41773::cve_program::6be926f7"
}
```

### `httpd:CVE-2021-41773::debian_tracker::1244f8c5` [debian_tracker] — dense text 779 chars

```text
CVE-2021-41773 | Debian Apache HTTP Server
A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.
Debian scope: local
Vulnerability type: Path Traversal
Fixed in: apache2 2.4.50-1
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2021-41773",
 "product_key": "httpd",
 "source_name": "debian_tracker",
 "source_type": "linux_distribution",
 "source_url": "https://security-tracker.debian.org/tracker/CVE-2021-41773",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "httpd/CVE-2021-41773__httpd__debian_tracker.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2021-41773::debian_tracker::1244f8c5"
}
```

### `httpd:CVE-2021-41773::nvd::03960952` [nvd] — dense text 1151 chars

```text
CVE-2021-41773 | Apache Apache HTTP Server
A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.
Vulnerability type: Path Traversal
Weakness: CWE-22
Severity: CRITICAL CVSS 9.8 (3.1)
CVSS vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
Attack: vector: N, complexity: L, privileges required: N, user interaction: N, scope: U
Impact: confidentiality impact: H; integrity impact: H; availability impact: H
Affected versions: >=2.4.49 <=2.4.49; >=34 <=34; >=35 <=35; >=17.1 <=17.1; >=17.2 <=17.2; >=17.3 <=17.3
Exploitation: public exploit available
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2021-41773",
 "product_key": "httpd",
 "source_name": "nvd",
 "source_type": "aggregator",
 "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
 "severity": "CRITICAL",
 "cvss_score": 9.8,
 "published_at": null,
 "affected_ranges": [
  {
   "raw": "2.4.49 2.4.49",
   "status": "affected",
   "platform": null,
   "package": null,
   "cpe_product": "http_server",
   "version_start": "2.4.49",
   "version_start_inclusive": true,
   "version_end": "2.4.49",
   "version_end_inclusive": true,
   "match_all": false,
   "rule": "start:N3.r11_bare|end:N3.r11_bare",
   "confidence": "high"
  },
  {
   "raw": "34 34",
   "status": "affected",
   "platform": null,
   "package": null,
   "cpe_product": "fedora",
   "version_start": "34",
   "version_start_inclusive": true,
   "version_end": "34",
   "version_end_inclusive": true,
   "match_all": false,
   "rule": "start:N3.r11_bare|end:N3.r11_bare",
   "confidence": "high"
  },
  {
   "raw": "35 35",
   "status": "affected",
   "platform": null,
   "package": null,
   "cpe_product": "fedora",
   "version_start": "35",
   "version_start_inclusive": true,
   "version_end": "35",
   "version_end_inclusive": true,
   "match_all": false,
   "rule": "start:N3.r11_bare|end:N3.r11_bare",
   "confidence": "high"
  }
 ],
 "n_affected_ranges": 7,
 "kev": false,
 "raw_ref": "httpd/CVE-2021-41773__httpd__nvd.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2021-41773::nvd::03960952"
}
```

### `httpd:CVE-2021-41773::redhat_security::436fbafe` [redhat_security] — dense text 1072 chars

```text
CVE-2021-41773 | Red Hat Apache HTTP Server
A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.
httpd: path traversal and file disclosure vulnerability
Vulnerability type: Path Traversal
Weakness: CWE-22
Severity: HIGH CVSS 7.5 (3.1)
CVSS vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
Prerequisites: This issue only affects httpd 2.4.49, earlier versions are not affected. Therefore this issue does not affect the versions of httpd shipped with Red Hat products.
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2021-41773",
 "product_key": "httpd",
 "source_name": "redhat_security",
 "source_type": "linux_distribution",
 "source_url": "https://access.redhat.com/security/cve/CVE-2021-41773",
 "severity": "HIGH",
 "cvss_score": 7.5,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "httpd/CVE-2021-41773__httpd__redhat_security.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2021-41773::redhat_security::436fbafe"
}
```

### `httpd:CVE-2021-41773::suse_security::7fd1e659` [suse_security] — dense text 1071 chars

```text
CVE-2021-41773 | SUSE Apache HTTP Server
A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.
Vulnerability type: Path Traversal
Severity: HIGH CVSS 4.3 (2.0)
Fixed in: apache2 2.4.58-150600.3.2; apache2-prefork 2.4.58-150600.3.2; apache2 2.4.62-150700.2.2; apache2-prefork 2.4.62-150700.2.4; apache2-devel 2.4.62-150700.2.1; apache2-utils 2.4.62-150700.2.4; apache2-worker 2.4.62-150700.2.4; apache2 2.4.63-160000.2.2; apache2-devel 2.4.63-160000.2.2; apache2-event 2.
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2021-41773",
 "product_key": "httpd",
 "source_name": "suse_security",
 "source_type": "linux_distribution",
 "source_url": "https://www.suse.com/security/cve/CVE-2021-41773.html",
 "severity": "HIGH",
 "cvss_score": 4.3,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "httpd/CVE-2021-41773__httpd__suse_security.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2021-41773::suse_security::7fd1e659"
}
```

### `httpd:CVE-2021-41773::ubuntu_tracker::d0b17b48` [ubuntu_tracker] — dense text 768 chars

```text
CVE-2021-41773 | Ubuntu (backport packaging) Ubuntu
A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.
Vulnerability type: Path Traversal
Fixed in: apache2 2.4.50-1
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2021-41773",
 "product_key": "httpd",
 "source_name": "ubuntu_tracker",
 "source_type": "linux_distribution",
 "source_url": "https://ubuntu.com/security/CVE-2021-41773",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "httpd/CVE-2021-41773__httpd__ubuntu_tracker.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2021-41773::ubuntu_tracker::d0b17b48"
}
```

## CVE-2022-26134 — product folder `confluence`
### `confluence:CVE-2022-26134::atlassian_security::dfd66ef2` [atlassian_security] — dense text 255 chars

```text
CVE-2022-26134 | Atlassian Atlassian Confluence
CVE-2022-26134 - Critical severity unauthenticated remote code execution vulnerability in Confluence Server and Data Center
Severity: CRITICAL
Fixed in: 7.4.17; 7.13.7; 7.14.3; 7.15.2; 7.16.4; 7.17.4; 7.18.1
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2022-26134",
 "product_key": "confluence",
 "source_name": "atlassian_security",
 "source_type": "vendor_advisory",
 "source_url": "https://confluence.atlassian.com/doc/confluence-security-advisory-2022-06-02-1130377146.html",
 "severity": "CRITICAL",
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "confluence/CVE-2022-26134__confluence__atlassian_security.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2022-26134::atlassian_security::dfd66ef2"
}
```

### `confluence:CVE-2022-26134::cert_eu::7c028641` [cert_eu] — dense text 1700 chars

```text
CVE-2022-26134
IICB Contact us Security Advisory 2022-040 Home Security Advisories Release Date: 03-06-2022 07:37:00 A A A A UPDATE: Critical Remote Code Execution Vulnerability in Confluence Download Download PDF MD5 SHA-1 SHA-256 SHA-512 Download MARKDOWN Download JSON History: 03/06/2022 --- v1.0 -- Initial publication 03/06/2022 --- v1.2 -- Update information about WAF workaround 04/06/2022 --- v1.3 -- Update information about patched versions and active exploitation 07/06/2022 --- v1.4 -- Update information about public POC and mitigation Summary On June 2, 2020, Confluence released an advisory about a critical vulnerability, identified CVE-2022-26134 with a severity score of 10 out of 10, which could lead to unauthenticated Remote Code Execution if exploited [1]. There is active exploitation of this vulnerability leading to installation of webshells and crypto-miners. Moreover, a POC of the vulnerability exploitation is now publicly available [5]. Technical Details CVE-2022-26134 is an Object-Graph Navigation Language (OGNL) injection vulnerability that would allow an unauthenticated attacker to execute arbitrary code on a Confluence Server or Data Center instance [4]. Exploiting it, attackers would be able to execute remote commands on the server without being authenticated and take full control of the server, for instance by uploading webshells [2]. Affected Products All versions of Confluence Server and Data Center prior to the fixed versions listed below are affected by this vulnerability. Fixed versions include: 7.4.17 7.13.7 7.14.3 7.15.2 7.16.4 7.17.4 7.18.1 Please note that Confluence instances hosted directly in Attlassian Cloud are not affected Recommendat
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2022-26134",
 "product_key": "confluence",
 "source_name": "cert_eu",
 "source_type": "cert",
 "source_url": "https://www.cert.europa.eu/publications/security-advisories/2022-040/",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": false,
 "raw_ref": "confluence/CVE-2022-26134__confluence__cert_eu.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2022-26134::cert_eu::7c028641"
}
```

### `confluence:CVE-2022-26134::cisa_kev::7947132c` [cisa_kev] — dense text 132 chars

```text
CVE-2022-26134 | Atlassian Confluence Server/Data Center
Exploitation: known exploited in the wild (CISA KEV); ransomware use: Known
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2022-26134",
 "product_key": "confluence",
 "source_name": "cisa_kev",
 "source_type": "exploitation_catalog",
 "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [],
 "n_affected_ranges": 0,
 "kev": true,
 "raw_ref": "confluence/CVE-2022-26134__confluence__cisa_kev.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2022-26134::cisa_kev::7947132c"
}
```

### `confluence:CVE-2022-26134::cve_program::3645ca78` [cve_program] — dense text 902 chars

```text
CVE-2022-26134 | Atlassian Atlassian Confluence
In affected versions of Confluence Server and Data Center, an OGNL injection vulnerability exists that would allow an unauthenticated attacker to execute arbitrary code on a Confluence Server or Data Center instance. The affected versions are from 1.3.0 before 7.4.17, from 7.13.0 before 7.13.7, from 7.14.0 before 7.14.3, from 7.15.0 before 7.15.2, from 7.16.0 before 7.16.4, from 7.17.0 before 7.17.4, and from 7.18.0 before 7.18.1.
Affected versions: >1.3.0 <7.4.17 (Atlassian:Confluence Data Center); >=7.13.0 <7.13.7 (Atlassian:Confluence Data Center); >=7.14.0 <7.14.3 (Atlassian:Confluence Data Center); >=7.15.0 <7.15.2 (Atlassian:Confluence Data Center); >=7.16.0 <7.16.4 (Atlassian:Confluence Data Center); >=7.17.0 <7.17.4 (Atlassian:Confluence Data Center); >=7.18.0 <7.18.1 (Atlassian:Confluence Data Center); >1.3.0 <7.4.17 (Atlassian:Confl
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2022-26134",
 "product_key": "confluence",
 "source_name": "cve_program",
 "source_type": "identifier_authority",
 "source_url": "https://www.cve.org/CVERecord?id=CVE-2022-26134",
 "severity": null,
 "cvss_score": null,
 "published_at": null,
 "affected_ranges": [
  {
   "raw": "1.3.0 7.4.17",
   "status": "affected",
   "platform": null,
   "package": "Atlassian:Confluence Data Center",
   "cpe_product": null,
   "version_start": "1.3.0",
   "version_start_inclusive": false,
   "version_end": "7.4.17",
   "version_end_inclusive": false,
   "match_all": false,
   "rule": "start:N3.r11_bare|end:N3.r11_bare",
   "confidence": "high"
  },
  {
   "raw": "7.13.0 7.13.7",
   "status": "affected",
   "platform": null,
   "package": "Atlassian:Confluence Data Center",
   "cpe_product": null,
   "version_start": "7.13.0",
   "version_start_inclusive": true,
   "version_end": "7.13.7",
   "version_end_inclusive": false,
   "match_all": false,
   "rule": "start:N3.r11_bare|end:N3.r11_bare",
   "confidence": "high"
  },
  {
   "raw": "7.14.0 7.14.3",
   "status": "affected",
   "platform": null,
   "package": "Atlassian:Confluence Data Center",
   "cpe_product": null,
   "version_start": "7.14.0",
   "version_start_inclusive": true,
   "version_end": "7.14.3",
   "version_end_inclusive": false,
   "match_all": false,
   "rule": "start:N3.r11_bare|end:N3.r11_bare",
   "confidence": "high"
  }
 ],
 "n_affected_ranges": 14,
 "kev": false,
 "raw_ref": "confluence/CVE-2022-26134__confluence__cve_program.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2022-26134::cve_program::3645ca78"
}
```

### `confluence:CVE-2022-26134::nvd::29e752e5` [nvd] — dense text 940 chars

```text
CVE-2022-26134 | Atlassian Atlassian Confluence
In affected versions of Confluence Server and Data Center, an OGNL injection vulnerability exists that would allow an unauthenticated attacker to execute arbitrary code on a Confluence Server or Data Center instance. The affected versions are from 1.3.0 before 7.4.17, from 7.13.0 before 7.13.7, from 7.14.0 before 7.14.3, from 7.15.0 before 7.15.2, from 7.16.0 before 7.16.4, from 7.17.0 before 7.17.4, and from 7.18.0 before 7.18.1.
Weakness: CWE-917
Severity: CRITICAL CVSS 9.8 (3.1)
CVSS vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
Attack: vector: N, complexity: L, privileges required: N, user interaction: N, scope: U
Impact: confidentiality impact: H; integrity impact: H; availability impact: H
Affected versions: >=1.3 <7.4.17; >=7.13.0 <7.13.7; >=7.14.0 <7.14.3; >=7.15.0 <7.15.2; >=7.16.0 <7.16.4; >=7.17.0 <7.17.4; >=7.18.0 <=7.18.0
Exploitation: public exploit available
```

Metadata (payload, excerpt):
```json
{
 "cve_id": "CVE-2022-26134",
 "product_key": "confluence",
 "source_name": "nvd",
 "source_type": "aggregator",
 "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2022-26134",
 "severity": "CRITICAL",
 "cvss_score": 9.8,
 "published_at": null,
 "affected_ranges": [
  {
   "raw": "1.3 7.4.17",
   "status": "affected",
   "platform": null,
   "package": null,
   "cpe_product": "confluence_data_center",
   "version_start": "1.3",
   "version_start_inclusive": true,
   "version_end": "7.4.17",
   "version_end_inclusive": false,
   "match_all": false,
   "rule": "start:N3.r11_bare|end:N3.r11_bare",
   "confidence": "high"
  },
  {
   "raw": "7.13.0 7.13.7",
   "status": "affected",
   "platform": null,
   "package": null,
   "cpe_product": "confluence_data_center",
   "version_start": "7.13.0",
   "version_start_inclusive": true,
   "version_end": "7.13.7",
   "version_end_inclusive": false,
   "match_all": false,
   "rule": "start:N3.r11_bare|end:N3.r11_bare",
   "confidence": "high"
  },
  {
   "raw": "7.14.0 7.14.3",
   "status": "affected",
   "platform": null,
   "package": null,
   "cpe_product": "confluence_data_center",
   "version_start": "7.14.0",
   "version_start_inclusive": true,
   "version_end": "7.14.3",
   "version_end_inclusive": false,
   "match_all": false,
   "rule": "start:N3.r11_bare|end:N3.r11_bare",
   "confidence": "high"
  }
 ],
 "n_affected_ranges": 14,
 "kev": false,
 "raw_ref": "confluence/CVE-2022-26134__confluence__nvd.json",
 "embed_version": "bge-small-en-v1.5+Qdrant-bm25+v1",
 "record_id": "CVE-2022-26134::nvd::29e752e5"
}
```
