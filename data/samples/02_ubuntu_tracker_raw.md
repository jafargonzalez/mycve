# Ubuntu CVE tracker — raw (cached in data/raw/ubuntu/)


---

## CVE-2026-128241  (file: ucl_apache2_0.json)

```json
{
 "id": "CVE-2026-128241",
 "published": "2026-11-13T00:00:00",
 "updated_at": "2026-11-13T20:21:08.073461+00:00",
 "description": "\nThe xmlwf tool in libexpat through 2.10.0 contains a symlink following\nvulnerability because -d output mode opens files with fopen(\"wb\"), which\nfollows symbolic links. Local attackers with write access to the output\ndirectory can plant a symlink at the expected output name to truncate or\noverwrite files writable by the xmlwf user.",
 "ubuntu_description": "",
 "notes": [
  {
   "author": "sbeattie",
   "note": "paraview uses system expat\nxotcl uses system expat\npoco uses system expat\ngdcm uses system expat\naudacity uses system expat\nsimgear uses system expat\ncoin3 uses system expat as of 4.0.0~CMake~6f54f1602475+ds1-1\nsitecopy uses system expat since 1:0.16.0-1 (dapper!)\ninsighttoolkit uses system expat as of 4.12.1-dfsg1"
  },
  {
   "author": "mdeslaur",
   "note": "apache2 uses system expat\napr-util uses system expat\ncmake uses system expat\nghostscript uses system expat\nfirefox uses system expat\nthunderbird uses system expat\nmatanza embeds an expat fork to parse its own config file, there\nis no attack vector there, we will not be fixing matanza."
  }
 ],
 "codename": null,
 "priority": "medium",
 "cvss3": 4.4,
 "impact": {
  "baseMetricV3": {
   "cvssV3": {
    "version": "3.1",
    "vectorString": "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:N/I:H/A:N",
    "attackVector": "LOCAL",
    "attackComplexity": "HIGH",
    "privilegesRequired": "LOW",
    "userInteraction": "REQUIRED",
    "scope": "UNCHANGED",
    "confidentialityImpact": "NONE",
    "integrityImpact": "HIGH",
    "availabilityImpact": "NONE",
    "baseScore": 4.4,
    "baseSeverity": "MEDIUM"
   }
  },
  "baseMetricV4": {
   "cvssV4": {
    "version": "4.0",
    "vectorString": "CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:P/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
    "baseMetrics": {
     "exploitabilityMetrics": {
      "attackVector": "LOCAL",
      "attackComplexity": "HIGH",
      "attackRequirements": "PRESENT",
      "privilegesRequired": "LOW",
      "userInteraction": "PASSIVE"
     },
     "vulnerableSystemImpactMetrics": {
      "confidentialityImpact": "NONE",
      "integrityImpact": "HIGH",
      "availabilityImpact": "NONE"
     },
     "subsequentSystemImpactMetrics": {
      "confidentialityImpact": "NONE",
      "integrityImpact": "NONE",
      "availabilityImpact": "NONE"
     }
    },
    "baseScore": 4.1,
    "baseSeverity": "MEDIUM"
   }
  }
 },
 "status": "active",
 "mitigation": "",
 "references": [
  "https://www.cve.org/CVERecord?id=CVE-2026-128241",
  "https://github.com/libexpat/libexpat",
  "https://github.com/libexpat/libexpat/blob/R_2_10_0/expat/xmlwf/xmlwf.c#L1272-L1275",
  "https://github.com/libexpat/libexpat/blob/R_2_10_0/expat/xmlwf/xmlwf.c#L1338-L1347",
  "https://github.com/libexpat/libexpat/pull/1502",
  "https://www.vulncheck.com/advisories/libexpat-xmlwf-through-2.10.0-symlink-following-via-d-output-directory"
 ],
 "bugs": [
  ""
 ],
 "patches": {
  "expat": [],
  "apache2": [],
  "apr-util": [],
  "cmake": [],
  "ghostscript": [],
  "texlive-bin": [],
  "xmlrpc-c": [],
  "vnc4": [],
  "wbxml2": [],
  "swish-e": [],
  "insighttoolkit4": [],
  "cadaver": [],
  "gdcm": [],
  "ayttm": [],
  "cableswig": [],
  "coin3": [],
  "matanza": [],
  "tdom": [],
  "vtk": [],
  "smart": [],
  "firefox": [],
  "thunderbird": [],
  "libxmltok": []
 },
 "tags": {},
 "packages": [
  {
   "name": "expat",
   "source": "https
... (truncated)
```


---

## CVE-2025-31492  (file: ucl_apache2_100.json)

```json
{
 "id": "CVE-2025-31492",
 "published": "2025-04-06T20:15:00",
 "updated_at": "2026-07-10T07:30:40.182932+00:00",
 "description": "\nmod_auth_openidc is an OpenID Certified authentication and authorization\nmodule for the Apache 2.x HTTP server that implements the OpenID Connect\nRelying Party functionality. Prior to 2.4.16.11, a bug in a\nmod_auth_openidc results in disclosure of protected content to\nunauthenticated users. The conditions for disclosure are an\nOIDCProviderAuthRequestMethod POST, a valid account, and there mustn't be\nany application-level gateway (or load balancer etc) protecting the server.\nWhen you request a protected resource, the response includes the HTTP\nstatus, the HTTP headers, the intended response (the self-submitting form),\nand the protected resource (with no headers). This is an example of a\nrequest for a protected resource, including all the data returned. In the\ncase where mod_auth_openidc returns a form, it has to return OK from\ncheck_userid so as not to go down the error path in httpd. This means httpd\nwill try to issue the protected resource. oidc_content_handler is called\nearly, which has the opportunity to prevent the normal output being issued\nby httpd. oidc_content_handler has a number of checks for when it\nintervenes, but it doesn't check for this case, so the handler returns\nDECLINED. Consequently, httpd appends the protected content to the\nresponse. The issue has been patched in mod_auth_openidc versions >=\n2.4.16.11.",
 "ubuntu_description": "",
 "notes": [],
 "codename": null,
 "priority": "medium",
 "cvss3": null,
 "impact": {
  "baseMetricV4": {
   "cvssV4": {
    "version": "4.0",
    "vectorString": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    "baseMetrics": {
     "exploitabilityMetrics": {
      "attackVector": "NETWORK",
      "attackComplexity": "LOW",
      "attackRequirements": "PRESENT",
      "privilegesRequired": "NONE",
      "userInteraction": "NONE"
     },
     "vulnerableSystemImpactMetrics": {
      "confidentialityImpact": "HIGH",
      "integrityImpact": "NONE",
      "availabilityImpact": "NONE"
     },
     "subsequentSystemImpactMetrics": {
      "confidentialityImpact": "NONE",
      "integrityImpact": "NONE",
      "availabilityImpact": "NONE"
     }
    },
    "baseScore": 8.2,
    "baseSeverity": "HIGH"
   }
  }
 },
 "status": "active",
 "mitigation": "",
 "references": [
  "https://www.cve.org/CVERecord?id=CVE-2025-31492",
  "https://github.com/OpenIDC/mod_auth_openidc/commit/b59b8ad63411857090ba1088e23fe414c690c127",
  "https://github.com/OpenIDC/mod_auth_openidc/security/advisories/GHSA-59jp-rwph-878r",
  "https://ubuntu.com/security/notices/USN-7446-1"
 ],
 "bugs": [
  ""
 ],
 "patches": {
  "libapache2-mod-auth-openidc": []
 },
 "tags": {},
 "packages": [
  {
   "name": "libapache2-mod-auth-openidc",
   "source": "https://ubuntu.com/security/cve?package=libapache2-mod-auth-openidc",
   "ubuntu": "https://packages.ubuntu.com/search?suite=all&section=all&arch=any&searchon=sourcenames&keywords=libapache2-mod-auth-openidc",
   "debian": "https://tracker.debian.org/pkg/libapache2-mod-auth-openidc",
   "statuses": [
    {
     "release_codename": "questing",
     "status": "ignored",
     "description": "end of life, was needed",
     "component": null,
     "pocket": "security"
    },
    {
     "release_codename": "stonking",
     "status": "not-affected",
     "description": "2.4.17-1",
     "component": null,
     "pocket"
... (truncated)
```


---

## CVE-2024-28757  (file: ucl_apache2_120.json)

```json
{
 "id": "CVE-2024-28757",
 "published": "2024-03-10T00:00:00",
 "updated_at": "2025-07-11T07:57:56.475523+00:00",
 "description": "\nlibexpat through 2.6.1 allows an XML Entity Expansion attack when there is\nisolated use of external parsers (created via\nXML_ExternalEntityParserCreate).",
 "ubuntu_description": "",
 "notes": [
  {
   "author": "sbeattie",
   "note": "paraview uses system expat\nxotcl uses system expat\npoco uses system expat\ngdcm uses system expat\naudacity uses system expat\nsimgear uses system expat\ncoin3 uses system expat as of 4.0.0~CMake~6f54f1602475+ds1-1\nsitecopy uses system expat since 1:0.16.0-1 (dapper!)\ninsighttoolkit uses system expat as of 4.12.1-dfsg1"
  },
  {
   "author": "mdeslaur",
   "note": "apache2 uses system expat\napr-util uses system expat\ncmake uses system expat\nghostscript uses system expat\nfirefox uses system expat"
  }
 ],
 "codename": null,
 "priority": "medium",
 "cvss3": 7.5,
 "impact": {
  "baseMetricV3": {
   "cvssV3": {
    "version": "3.1",
    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "attackVector": "NETWORK",
    "attackComplexity": "LOW",
    "privilegesRequired": "NONE",
    "userInteraction": "NONE",
    "scope": "UNCHANGED",
    "confidentialityImpact": "NONE",
    "integrityImpact": "NONE",
    "availabilityImpact": "HIGH",
    "baseScore": 7.5,
    "baseSeverity": "HIGH"
   }
  }
 },
 "status": "active",
 "mitigation": "",
 "references": [
  "https://github.com/libexpat/libexpat/pull/842",
  "https://ubuntu.com/security/notices/USN-6694-1",
  "https://www.cve.org/CVERecord?id=CVE-2024-28757"
 ],
 "bugs": [
  "https://github.com/libexpat/libexpat/issues/839",
  "http://bugs.debian.org/cgi-bin/bugreport.cgi?bug=1065868",
  "https://bugzilla.redhat.com/show_bug.cgi?id=2268766"
 ],
 "patches": {
  "expat": [
   "upstream: https://github.com/libexpat/libexpat/commit/1d50b80cf31de87750103656f6eb693746854aa8",
   "upstream: https://github.com/libexpat/libexpat/commit/072eca0b72373da103ce15f8f62d1d7b52695454"
  ],
  "apache2": [],
  "apr-util": [],
  "cmake": [],
  "ghostscript": [],
  "texlive-bin": [],
  "xmlrpc-c": [],
  "vnc4": [],
  "wbxml2": [],
  "swish-e": [],
  "insighttoolkit4": [],
  "cadaver": [],
  "gdcm": [],
  "ayttm": [],
  "cableswig": [],
  "coin3": [],
  "matanza": [],
  "tdom": [],
  "vtk": [],
  "smart": [],
  "firefox": [],
  "thunderbird": [],
  "libxmltok": []
 },
 "tags": {},
 "packages": [
  {
   "name": "expat",
   "source": "https://ubuntu.com/security/cve?package=expat",
   "ubuntu": "https://packages.ubuntu.com/search?suite=all&section=all&arch=any&searchon=sourcenames&keywords=expat",
   "debian": "https://tracker.debian.org/pkg/expat",
   "statuses": [
    {
     "release_codename": "stonking",
     "status": "not-affected",
     "description": "2.6.1-2build1",
     "component": null,
     "pocket": "security"
    },
    {
     "release_codename": "upstream",
     "status": "needs-triage",
     "description": "",
     "component": null,
     "pocket": "security"
    },
    {
     "release_codename": "bionic",
     "status": "ignored",
     "description": "changes too intrusive",
     "component": null,
     "pocket": "security"
    },
    {
     "release_codename": "focal",
     "status": "ignored",
     "description": "end of standard support, was ignored [changes too intrusive]",
     "component": null,
     "pocket": "security"
    },
    {
     "release_codename": "xenial",
     "status": "ignored",
     "descript
... (truncated)
```

