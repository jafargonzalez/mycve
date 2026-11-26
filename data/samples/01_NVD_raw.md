# NVD — raw API records (as cached in data/raw/nvd/)


---

## CVE-2016-8612   (file: nvd_cpe_2_3_a_apache_http_server_2018-01-01_2018-04-30_0.json)

```json
{
 "id": "CVE-2016-8612",
 "sourceIdentifier": "secalert@redhat.com",
 "published": "2018-03-09T20:29:00.410",
 "lastModified": "2026-06-17T00:54:36.197",
 "vulnStatus": "Modified",
 "cveTags": [],
 "descriptions": [
  {
   "lang": "en",
   "value": "Apache HTTP Server mod_cluster before version httpd 2.4.23 is vulnerable to an Improper Input Validation in the protocol parsing logic in the load balancer resulting in a Segmentation Fault in the serving httpd process."
  },
  {
   "lang": "es",
   "value": "Apache HTTP Server mod_cluster, en versiones anteriores a httpd 2.4.23, es vulnerable a una validación de entradas incorrecta en la lógica de análisis de protocolo en el balanceador de carga, lo que resulta en un fallo de segmentación en el proceso httpd en servicio."
  }
 ],
 "affected": [
  {
   "source": "secalert@redhat.com",
   "affectedData": [
    {
     "vendor": "Red Hat, Inc.",
     "product": "mod_cluster",
     "versions": [
      {
       "version": "httpd 2.4.23",
       "status": "affected"
      }
     ]
    }
   ]
  }
 ],
 "metrics": {
  "cvssMetricV30": [
   {
    "source": "nvd@nist.gov",
    "type": "Primary",
    "cvssData": {
     "version": "3.0",
     "vectorString": "CVSS:3.0/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
     "baseScore": 4.3,
     "baseSeverity": "MEDIUM",
     "attackVector": "ADJACENT_NETWORK",
     "attackComplexity": "LOW",
     "privilegesRequired": "NONE",
     "userInteraction": "NONE",
     "scope": "UNCHANGED",
     "confidentialityImpact": "NONE",
     "integrityImpact": "NONE",
     "availabilityImpact": "LOW"
    },
    "exploitabilityScore": 2.8,
    "impactScore": 1.4
   }
  ],
  "cvssMetricV2": [
   {
    "source": "nvd@nist.gov",
    "type": "Primary",
    "cvssData": {
     "version": "2.0",
     "vectorString": "AV:A/AC:L/Au:N/C:N/I:N/A:P",
     "baseScore": 3.3,
     "accessVector": "ADJACENT_NETWORK",
     "accessComplexity": "LOW",
     "authentication": "NONE",
     "confidentialityImpact": "NONE",
     "integrityImpact": "NONE",
     "availabilityImpact": "PARTIAL"
    },
    "baseSeverity": "LOW",
    "exploitabilityScore": 6.5,
    "impactScore": 2.9,
    "acInsufInfo": false,
    "obtainAllPrivilege": false,
    "obtainUserPrivilege": false,
    "obtainOtherPrivilege": false,
    "userInteractionRequired": false
   }
  ]
 },
 "weaknesses": [
  {
   "source": "secalert@redhat.com",
   "type": "Secondary",
   "description": [
    {
     "lang": "en",
     "value": "CWE-20"
    }
   ]
  },
  {
   "source": "nvd@nist.gov",
   "type": "Secondary",
   "description": [
    {
     "lang": "en",
     "value": "CWE-20"
    }
   ]
  }
 ],
 "configurations": [
  {
   "nodes": [
    {
     "operator": "OR",
     "negate": false,
     "cpeMatch": [
      {
       "vulnerable": true,
       "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
       "versionEndExcluding": "2.4.23",
       "matchCriteriaId": "77209686-DDBE-44AD-8C6E-6AD5EFB0FBE6"
      }
     ]
    }
   ]
  },
  {
   "nodes": [
    {
     "operator": "OR",
     "negate": false,
     "cpeMatch": [
      {
       "vulnerable": true,
       "criteria": "cpe:2.3:o:redhat:enterprise_linux:6.0:*:*:*:*:*:*:*",
       "matchCriteriaId": "2F6AB192-9D7D-4A9A-8995-E53A9DE9EAFC"
      },
      {
       "vulnerable": true,
       "criteria": "cpe:2.3:o:redhat:enterprise_linux:7.0:*:*:*:*:*:*:*",
       "matchCriteriaId": "142AD0DD-4CF3-4D74-9442-459CE3347E3A"
      }
     ]
    }
   ]
  },
  {
   "nodes": [
    {
     "operator": 
... (truncated)
```


---

## CVE-2021-33193   (file: nvd_cpe_2_3_a_apache_http_server_2021-08-13_2021-12-10_0.json)

```json
{
 "id": "CVE-2021-33193",
 "sourceIdentifier": "security@apache.org",
 "published": "2021-08-16T08:15:11.480",
 "lastModified": "2026-06-17T03:54:19.957",
 "vulnStatus": "Analyzed",
 "cveTags": [],
 "descriptions": [
  {
   "lang": "en",
   "value": "A crafted method sent through HTTP/2 will bypass validation and be forwarded by mod_proxy, which can lead to request splitting or cache poisoning. This issue affects Apache HTTP Server 2.4.17 to 2.4.48."
  },
  {
   "lang": "es",
   "value": "Un método diseñado enviado mediante HTTP/2 omitirá la comprobación y será reenviado por mod_proxy, lo que puede conllevar a la división de peticiones o el envenenamiento de la caché. Este problema afecta a Apache HTTP Server versiones 2.4.17 a 2.4.48."
  }
 ],
 "affected": [
  {
   "source": "security@apache.org",
   "affectedData": [
    {
     "vendor": "Apache Software Foundation",
     "product": "Apache HTTP Server",
     "versions": [
      {
       "version": "Apache HTTP Server 2.4 2.4.17 to 2.4.48",
       "status": "affected"
      }
     ]
    }
   ]
  }
 ],
 "metrics": {
  "cvssMetricV31": [
   {
    "source": "nvd@nist.gov",
    "type": "Primary",
    "cvssData": {
     "version": "3.1",
     "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
     "baseScore": 7.5,
     "baseSeverity": "HIGH",
     "attackVector": "NETWORK",
     "attackComplexity": "LOW",
     "privilegesRequired": "NONE",
     "userInteraction": "NONE",
     "scope": "UNCHANGED",
     "confidentialityImpact": "NONE",
     "integrityImpact": "HIGH",
     "availabilityImpact": "NONE"
    },
    "exploitabilityScore": 3.9,
    "impactScore": 3.6
   }
  ],
  "cvssMetricV2": [
   {
    "source": "nvd@nist.gov",
    "type": "Primary",
    "cvssData": {
     "version": "2.0",
     "vectorString": "AV:N/AC:L/Au:N/C:N/I:P/A:N",
     "baseScore": 5.0,
     "accessVector": "NETWORK",
     "accessComplexity": "LOW",
     "authentication": "NONE",
     "confidentialityImpact": "NONE",
     "integrityImpact": "PARTIAL",
     "availabilityImpact": "NONE"
    },
    "baseSeverity": "MEDIUM",
    "exploitabilityScore": 10.0,
    "impactScore": 2.9,
    "acInsufInfo": false,
    "obtainAllPrivilege": false,
    "obtainUserPrivilege": false,
    "obtainOtherPrivilege": false,
    "userInteractionRequired": false
   }
  ]
 },
 "weaknesses": [
  {
   "source": "nvd@nist.gov",
   "type": "Primary",
   "description": [
    {
     "lang": "en",
     "value": "NVD-CWE-Other"
    }
   ]
  }
 ],
 "configurations": [
  {
   "nodes": [
    {
     "operator": "OR",
     "negate": false,
     "cpeMatch": [
      {
       "vulnerable": true,
       "criteria": "cpe:2.3:o:debian:debian_linux:10.0:*:*:*:*:*:*:*",
       "matchCriteriaId": "07B237A9-69A3-4A9C-9DA0-4E06BD37AE73"
      }
     ]
    }
   ]
  },
  {
   "nodes": [
    {
     "operator": "OR",
     "negate": false,
     "cpeMatch": [
      {
       "vulnerable": true,
       "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
       "versionStartIncluding": "2.4.17",
       "versionEndExcluding": "2.4.49",
       "matchCriteriaId": "D8347A4B-8AA1-4BA6-9C58-8BC8EE9B1408"
      }
     ]
    }
   ]
  },
  {
   "nodes": [
    {
     "operator": "OR",
     "negate": false,
     "cpeMatch": [
      {
       "vulnerable": true,
       "criteria": "cpe:2.3:o:fedoraproject:fedora:34:*:*:*:*:*:*:*",
       "matchCriteriaId": "A930E247-0B43-43CB-98FF-6CE7B8189835"
      },
      {
       "vulnerable": true,
       "criteria": "cpe:2.
... (truncated)
```


---

## CVE-2017-18083   (file: nvd_cpe_2_3_a_atlassian_confluence_2018-01-01_2018-04-30_0.json)

```json
{
 "id": "CVE-2017-18083",
 "sourceIdentifier": "security@atlassian.com",
 "published": "2018-02-02T14:29:01.263",
 "lastModified": "2026-06-17T01:12:10.453",
 "vulnStatus": "Modified",
 "cveTags": [],
 "descriptions": [
  {
   "lang": "en",
   "value": "The editinword resource in Atlassian Confluence Server before version 6.4.0 allows remote attackers to inject arbitrary HTML or JavaScript via a cross site scripting (XSS) vulnerability through the contents of an uploaded file."
  },
  {
   "lang": "es",
   "value": "El recurso editinword en Atlassian Confluence Server, en versiones anteriores a la 6.4.0, permite que atacantes remotos inyecten HTML o JavaScript arbitrario mediante una vulnerabilidad Cross-Site Scripting (XSS) a través del contenido de un archivo subido."
  }
 ],
 "affected": [
  {
   "source": "security@atlassian.com",
   "affectedData": [
    {
     "vendor": "Atlassian",
     "product": "Confluence",
     "versions": [
      {
       "version": "prior to 6.4.0",
       "status": "affected"
      }
     ]
    }
   ]
  }
 ],
 "metrics": {
  "cvssMetricV30": [
   {
    "source": "nvd@nist.gov",
    "type": "Primary",
    "cvssData": {
     "version": "3.0",
     "vectorString": "CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
     "baseScore": 5.4,
     "baseSeverity": "MEDIUM",
     "attackVector": "NETWORK",
     "attackComplexity": "LOW",
     "privilegesRequired": "LOW",
     "userInteraction": "REQUIRED",
     "scope": "CHANGED",
     "confidentialityImpact": "LOW",
     "integrityImpact": "LOW",
     "availabilityImpact": "NONE"
    },
    "exploitabilityScore": 2.3,
    "impactScore": 2.7
   }
  ],
  "cvssMetricV2": [
   {
    "source": "nvd@nist.gov",
    "type": "Primary",
    "cvssData": {
     "version": "2.0",
     "vectorString": "AV:N/AC:M/Au:S/C:N/I:P/A:N",
     "baseScore": 3.5,
     "accessVector": "NETWORK",
     "accessComplexity": "MEDIUM",
     "authentication": "SINGLE",
     "confidentialityImpact": "NONE",
     "integrityImpact": "PARTIAL",
     "availabilityImpact": "NONE"
    },
    "baseSeverity": "LOW",
    "exploitabilityScore": 6.8,
    "impactScore": 2.9,
    "acInsufInfo": false,
    "obtainAllPrivilege": false,
    "obtainUserPrivilege": false,
    "obtainOtherPrivilege": false,
    "userInteractionRequired": true
   }
  ]
 },
 "weaknesses": [
  {
   "source": "nvd@nist.gov",
   "type": "Primary",
   "description": [
    {
     "lang": "en",
     "value": "CWE-79"
    }
   ]
  }
 ],
 "configurations": [
  {
   "nodes": [
    {
     "operator": "OR",
     "negate": false,
     "cpeMatch": [
      {
       "vulnerable": true,
       "criteria": "cpe:2.3:a:atlassian:confluence:*:*:*:*:*:*:*:*",
       "versionEndExcluding": "6.4.0",
       "matchCriteriaId": "C972D279-9B88-43EB-B8B4-30A136DA42F5"
      }
     ]
    }
   ]
  }
 ],
 "references": [
  {
   "url": "https://jira.atlassian.com/browse/CONFSERVER-54903",
   "source": "security@atlassian.com",
   "tags": [
    "Issue Tracking",
    "Vendor Advisory"
   ]
  },
  {
   "url": "https://jira.atlassian.com/browse/CONFSERVER-54903",
   "source": "af854a3a-2127-422b-91ae-364da2661108",
   "tags": [
    "Issue Tracking",
    "Vendor Advisory"
   ]
  }
 ]
}
```

