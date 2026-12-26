# One normalized KB record — `(CVE x source)` = one Qdrant point

File: `data/vulnerability_dataset/httpd/CVE-2021-41773__httpd__cve_program.json` (source of truth, never modified by ingest).
Ingest normalizes it in memory (`kb/normalize.py`) and builds two retrieval texts (`kb/texts.py`).

## Raw record (trimmed)

```json
{
 "record_id": "CVE-2021-41773::cve_program::6be926f7",
 "cve_id": "CVE-2021-41773",
 "source": {
  "name": "cve_program",
  "type": "identifier_authority",
  "url": "https://www.cve.org/CVERecord?id=CVE-2021-41773",
  "document_title": "CVE-2021-41773",
  "document_id": "CVE-2021-41773",
  "published_at": "2021-10-05T08:40:12.000Z",
  "updated_at": "2025-10-21T23:25:30.864Z",
  "retrieved_at": "2026-12-23T07:33:12+00:00",
  "language": "en"
 },
 "vulnerability": {
  "title": null,
  "description": "A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration \"require all denied\", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.",
  "summary": null,
  "state": "PUBLISHED",
  "published_at": "2021-10-05T08:40:12.000Z",
  "updated_at": "2025-10-21T23:25:30.864Z",
  "assigning_cna": "apache",
  "vendor": "Apache",
  "product": "Apache HTTP Server",
  "product_family": null,
  "component": null,
  "vulnerability_type": [],
  "cwe": [
   "CWE-22 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"
  ]
 },
 "severity": {
  "severity": null,
  "cvss": []
 },
 "versions": {
  "affected": [
   {
    "version_start": null,
    "version_start_inclusive": null,
    "version_end": "2.4",
    "version_end_inclusive": false,
    "status": "affected",
    "platform": null,
    "package": "Apache Software Foundation:Apache HTTP Server",
    "ecosystem": null,
    "source_note": "parsed from CNA text: Apache HTTP Server 2.4 2.4.49"
   }
  ],
  "fixed": [],
  "unaffected": [],
  "affected_platforms": [],
  "affected_configurations": [],
  "package_names": [
   "Apache HTTP Server"
  ],
  "notes": null
 },
 "exploitation": {
  "exploit_available": null,
  "exploit_references": [],
  "exploit_types": [],
  "exploit_verified": null,
  "known_exploited": null,
  "cisa_kev": null,
  "kev_date_added": null,
  "kev_due_date": null,
  "ransomware_use": null,
  "evidence": []
 },
 "remediation": {
  "patches": [],
  "commits": [],
  "release_versions": [],
  "release_dates": [],
  "patch_description": null,
  "mitigations": [],
  "workarounds": [],
  "remediation_steps": null
 },
 "metadata": {
  "extraction_confidence": null,
  "last_verified_at": null,
  "notes": "credits: This issue was reported by Ash Daulton along with the cPanel Security Team; ",
  "raw_data": {
   "affected": [
    {
     "product": "Apache HTTP Server",
     "vendor": "Apache Software Foundation",
     "versions": [
      {
       "status": "affected",
       "version": "Apache HTTP Server 2.4 2.4.49"
      }
     ]
    }
   ],
   "credits": [
    {
     "lang": "en",
     "value": "This issue was reported by Ash Daulton along with the cPanel Security Team"
    }
   ],
   "descriptions": [
    {
     "lang": "en",
     "value": "A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration \"require all denied\", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013."
    }
   ],
   "metrics": [
    {
     "other": {
      "content": {
       "other": "critical"
      },
      "type": "unknown"
     }
    }
   ],
   "problemTypes": [
    {
     "descriptions": [
      {
       "cweId": "CWE-22",
       "description": "CWE-22 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
       "lang": "en",
       "type": "CWE"
      }
     ]
    }
   ],
   "providerMetadata": {
    "dateUpdated": "2022-08-14T01:06:21.000Z",
    "orgId": "f0158376-9dc2-43b6-827c-5f631a4d8d09",
    "shortName": "apache"
   },
   "references": [
    {
     "tags": [
      "x_refsource_MISC"
     ],
     "url": "https://httpd.apache.org/security/vulnerabilities_24.html"
    },
    {
     "name": "[httpd-users] 20211005 [users@httpd] CVE-2021-41773: Path traversal and file disclosure vulnerability in Apache HTTP Server 2.4.49",
     "tags": [
      "mailing-list",
      "x_refsource_MLIST"
     ],
     "url": "https://lists.apache.org/thread.html/r6abf5f2ba6f1aa8b1030f95367aaf17660c4e4c78cb2338aee18982f%40%3Cusers.httpd.apache.org%3E"
    },
    {
     "name": "[announce] 20211005 CVE-2021-41773: Path traversal and file disclosure vulnerability in Apache HTTP Server 2.4.49",
     "tags": [
      "mailing-list",
      "x_refsource_MLIST"
     ],
     "url": "https://lists.apache.org/thread.html/r98d704ed4377ed889d40479db79ed1ee2f43b2ebdd79ce84b042df45%40%3Cannounce.apache.org%3E"
    },
    {
     "name": "[oss-security] 20211005 CVE-2021-41773: Path traversal and file disclosure vulnerability in Apache HTTP Server 2.4.49",
     "tags": [
      "mailing-list",
      "x_refsource_MLIST"
     ],
     "url": "http://www.openwall.com/lists/oss-security/2021/10/05/2"
    },
    {
     "name": "[oss-security] 20211007 RE: CVE-2021-41773: Path traversal and file disclosure vulnerability in Apache HTTP Server 2.4.49",
     "tags": [
      "mailing-list",
      "x_refsource_MLIST"
     ],
     "url": "http://www.openwall.com/lists/oss-security/2021/10/07/1"
    },
    {
     "name": "[announce] 20211007 C
```

## Normalized block (what version matching uses; each value carries its rule id)

```json
{
 "schema": "norm_v1",
 "dates": {
  "published_at": "2021-10-05",
  "updated_at": "2025-10-21",
  "retrieved_at": "2026-12-23",
  "rule": "N1.r1_iso"
 },
 "vulnerability": {
  "cwe": [
   "CWE-22"
  ],
  "cwe_rule": "N4.r1_cwe_token",
  "vulnerability_type": [
   "Path Traversal"
  ],
  "vulnerability_type_rules": [
   "N6.r1_keyword",
   "N6.r2_cwe_map"
  ],
  "package": null
 },
 "versions": {
  "affected": [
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
  "unaffected": [],
  "fixed": [],
  "package_names": [
   "Apache HTTP Server"
  ],
  "rules": [
   "N3.r1-r13",
   "N2.r1"
  ]
 },
 "exploitation": {
  "known_exploited": null,
  "cisa_kev": null,
  "exploit_available": null,
  "exploit_verified": null,
  "ransomware_use": null,
  "kev_date_added": null,
  "kev_due_date": null,
  "rule": "N5.bool_absent"
 },
 "remediation": {
  "release_dates": [],
  "rule": "N1.r1_iso"
 }
}
```

## Dense text (embedded with BAAI/bge-small-en-v1.5, budget 1700 chars)

```text
CVE-2021-41773 | Apache Apache HTTP Server
A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.
Vulnerability type: Path Traversal
Weakness: CWE-22
Affected versions: <2.4 (Apache Software Foundation:Apache HTTP Server)
```

## Sparse text (first 600 chars; tokens for Qdrant/bm25)

```text
CVE-2021-41773 Apache Apache HTTP Server 2.4 Apache Software Foundation:Apache HTTP Server CWE-22 22 Path Traversal Path Traversal cve_program identifier_authority cve.org cna
```
