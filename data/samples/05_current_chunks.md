# Current chunking (paragraph-based, 1400 chars) — for review


---

## chunks mentioning CVE-2024-6387


### `nvd:CVE-2024-6387#c0` [NVD] (1368 chars)

```
CVE-2024-6387
A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.

CVSS 8.1

Reference: https://access.redhat.com/errata/RHSA-2024:4312 (Third Party Advisory)
Reference: https://access.redhat.com/errata/RHSA-2024:4340 (Third Party Advisory)
Reference: https://access.redhat.com/errata/RHSA-2024:4389 (Third Party Advisory)
Reference: https://access.redhat.com/errata/RHSA-2024:4469 (Third Party Advisory)
Reference: https://access.redhat.com/errata/RHSA-2024:4474 (Third Party Advisory)
Reference: https://access.redhat.com/errata/RHSA-2024:4479 (Third Party Advisory)
Reference: https://access.redhat.com/errata/RHSA-2024:4484 (Third Party Advisory)
Reference: http…
```

### `ubuntu:CVE-2024-6387#c0` [Ubuntu Security Tracker] (978 chars)

```
CVE-2024-6387: 
A security regression (CVE-2006-5051) was discovered in OpenSSH's server
(sshd). There is a race condition which can lead sshd to handle some
signals in an unsafe manner. An unauthenticated, remote attacker may be
able to trigger it by failing to authenticate within a set time period.

Package openssh (Ubuntu):
  trusty: not-affected -> introduced in v8.5p1
  jammy: released -> 1:8.9p1-3ubuntu0.10
  mantic: released -> 1:9.3p1-1ubuntu3.6
  noble: released -> 1:9.6p1-3ubuntu13.3
  upstream: released -> 9.8p1
  xenial: not-affected -> introduced in v8.5p1
  bionic: not-affected -> introduced in v8.5p1
  focal: not-affected -> introduced in v8.5p1

Package openssh-ssh1 (Ubuntu):
  bionic: not-affected -> introduced in v8.5p1
  focal: not-affected -> introduced in v8.5p1
  jammy: not-affected -> introduced in v8.5p1
  mantic: not-affected -> introduced in v8.5p1
  noble: not-…
```

---

## chunks mentioning CVE-2019-6111


### `nvd:CVE-2019-6111#c0` [NVD] (595 chars)

```
CVE-2019-6111
An issue was discovered in OpenSSH 7.9. Due to the scp implementation being derived from 1983 rcp, the server chooses which files/directories are sent to the client. However, the scp client only performs cursory validation of the object name returned (only directory traversal attacks are prevented). A malicious scp server (or Man-in-The-Middle attacker) can overwrite arbitrary files in the scp client target directory. If recursive operation (-r) is performed, the server can manipulate subdirectories as well (for example, to overwrite the .ssh/authorized_keys file).

CVSS 5.9
```

### `nvd:CVE-2019-6111#c1` [NVD] (1467 chars)

```
ive operation (-r) is performed, the server can manipulate subdirectories as well (for example, to overwrite the .ssh/authorized_keys file).

CVSS 5.9

Reference: http://lists.opensuse.org/opensuse-security-announce/2019-06/msg00058.html (Broken Link)
Reference: http://www.openwall.com/lists/oss-security/2019/04/18/1 (Mailing List, Third Party Advisory)
Reference: http://www.openwall.com/lists/oss-security/2022/08/02/1 (Mailing List, Third Party Advisory)
Reference: http://www.securityfocus.com/bid/106741 (Broken Link, Third Party Advisory, VDB Entry)
Reference: https://access.redhat.com/errata/RHSA-2019:3702 (Third Party Advisory)
Reference: https://bugzilla.redhat.com/show_bug.cgi?id=1677794 (Exploit, Issue Tracking, Third Party Advisory)
Reference: https://cert-portal.siemens.com/productcert/pdf/ssa-412672.pdf (Third Party Advisory)
Reference: https://cvsweb.openbsd.org/src/usr.bin/ss…
```

### `ubuntu:CVE-2019-6111#c0` [Ubuntu Security Tracker] (1245 chars)

```
CVE-2019-6111: 
An issue was discovered in OpenSSH 7.9. Due to the scp implementation being
derived from 1983 rcp, the server chooses which files/directories are sent
to the client. However, the scp client only performs cursory validation of
the object name returned (only directory traversal attacks are prevented).
A malicious scp server (or Man-in-The-Middle attacker) can overwrite
arbitrary files in the scp client target directory. If recursive operation
(-r) is performed, the server can manipulate subdirectories as well (for
example, to overwrite the .ssh/authorized_keys file).

Package openssh (Ubuntu):
  impish: not-affected -> 1:7.9p1-10
  groovy: not-affected -> 1:7.9p1-10
  kinetic: not-affected -> 1:7.9p1-10
  bionic: released -> 1:7.6p1-4ubuntu0.3
  cosmic: released -> 1:7.7p1-4ubuntu0.3
  disco: not-affected -> 1:7.9p1-10
  eoan: not-affected -> 1:7.9p1-10
  hirsute: not-affec…
```

### `ubuntu:CVE-2019-6111#c1` [Ubuntu Security Tracker] (739 chars)

```
-10
  noble: not-affected -> 1:7.9p1-10
  oracular: not-affected -> 1:7.9p1-10
  jammy: not-affected -> 1:7.9p1-10
  focal: not-affected -> 1:7.9p1-10

Package openssh-ssh1 (Ubuntu):
  groovy: ignored -> end of life
  hirsute: ignored -> end of life
  kinetic: ignored -> end of life, was needs-triage
  cosmic: ignored -> end of life
  disco: ignored -> end of life
  eoan: ignored -> end of life
  impish: ignored -> end of life
  trusty: DNE
  upstream: ignored -> frozen on openssh 7.5p
  xenial: DNE
  lunar: ignored -> end of life, was needs-triage
  mantic: ignored -> end of life, was needs-triage
  focal: ignored
  jammy: ignored
  noble: ignored
  oracular: ignored
  bionic: ignored -> end of standard support, was needs-triage
```

---

## chunks mentioning CVE-2021-41773


### `nvd:CVE-2021-41773#c0` [NVD] (679 chars)

```
CVE-2021-41773
A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.

CVSS 9.8
```

### `nvd:CVE-2021-41773#c1` [NVD] (1514 chars)

```
ue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.

CVSS 9.8

Reference: http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal-Remote-Code-Execution.html (Exploit, Third Party Advisory, VDB Entry)
Reference: http://packetstormsecurity.com/files/164418/Apache-HTTP-Server-2.4.49-Path-Traversal.html (Exploit, Third Party Advisory, VDB Entry)
Reference: http://packetstormsecurity.com/files/164629/Apache-2.4.49-2.4.50-Traversal-Remote-Code-Execution.html (Exploit, Third Party Advisory, VDB Entry)
Reference: http://packetstormsecurity.com/files/164941/Apache-HTTP-Server-2.4.50-Remote-Code-Execution.html (Exploit, Third Party Advisory, VDB Entry)
Reference: http://www.openwall.com/lists/oss-security/2021/10/05/2 (Mailing List, Third Party Advisory)
Reference: http://www.openw…
```

### `nvd:CVE-2021-41773#c2` [NVD] (254 chars)

```
(Exploit, Mailing List, Third Party Advisory)
Reference: http://www.openwall.com/lists/oss-security/2021/10/08/4 (Mailing List, Third Party Advisory)

Reference: http://www.openwall.com/lists/oss-security/2021/10/08/5 (Mailing List, Third Party Advisory)
```

### `ubuntu:CVE-2021-41773#c0` [Ubuntu Security Tracker] (891 chars)

```
CVE-2021-41773: 
A flaw was found in a change made to path normalization in Apache HTTP
Server 2.4.49. An attacker could use a path traversal attack to map URLs to
files outside the directories configured by Alias-like directives. If files
outside of these directories are not protected by the usual default
configuration "require all denied", these requests can succeed. If CGI
scripts are also enabled for these aliased pathes, this could allow for
remote code execution. This issue is known to be exploited in the wild.
This issue only affects Apache 2.4.49 and not earlier versions. The fix in
Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.

Package apache2 (Ubuntu):
  bionic: not-affected
  jammy: not-affected
  focal: not-affected
  hirsute: not-affected
  impish: not-affected
  trusty: not-affected
  upstream: released -> 2.4.50-1
  xenial: not-affected
```
