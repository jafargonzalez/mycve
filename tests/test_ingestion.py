"""Unit tests for the Qdrant ingestion pipeline.

Run:  .\\.venv\\Scripts\\python.exe -m pytest tests -q
Model-dependent parts are covered by kb/test_qdrant_ingestion.py only through
pure functions (no downloads); integration is exercised by tools/probe_qdrant.py.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from kb import ingest_qdrant as iq
from kb import normalize as nz
from kb import qdrant_store as qs
from kb import texts as tx

SAMPLE = {
    "record_id": "CVE-2020-13920::cve_program::d7bdb02e",
    "cve_id": "CVE-2020-13920",
    "source": {"name": "cve_program", "type": "identifier_authority",
               "url": "https://www.cve.org/CVERecord?id=CVE-2020-13920",
               "document_id": "CVE-2020-13920",
               "document_title": "CVE-2020-13920",
               "published_at": "2020-09-10T00:00:00.000Z",
               "updated_at": "2024-08-04T12:32:14.288Z", "language": "en"},
    "vulnerability": {"title": None,
                      "description": "Apache ActiveMQ binds the JMX RMI registry "
                                     "without authentication, allowing a man in "
                                     "the middle to intercept credentials. "
                                     "Upgrade to Apache ActiveMQ 5.15.12.",
                      "summary": None, "vendor": "Apache", "product": "Apache ActiveMQ",
                      "product_family": None, "component": None,
                      "vulnerability_type": [], "cwe": ["CWE-022: Path Traversal"],
                      "published_at": "2020-09-10T00:00:00.000Z"},
    "severity": {"severity": "HIGH", "cvss": [{"version": "3.1", "score": 7.5,
                                               "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]},
    "versions": {"affected": [{"version_start": "Apache ActiveMQ version prior to 5.15.12",
                               "version_start_inclusive": True,
                               "version_end": "Apache ActiveMQ version prior to 5.15.12",
                               "version_end_inclusive": True, "status": "affected",
                               "platform": None, "package": "n/a:Apache ActiveMQ"}],
                 "fixed": [], "unaffected": [], "package_names": ["n/a:activemq-broker"]},
    "attack": {}, "impact": {},
    "remediation": {"patches": [], "commits": [], "release_versions": ["5.15.12"]},
    "exploitation": {"ransomware_use": "Unknown", "known_exploited": None},
    "references": [{"url": "http://activemq.apache.org/security-advisories.data/"
                           "CVE-2020-13920-announcement.txt"}],
    "tags": ["cve.org", "cna"], "metadata": {"raw_data": {}},
}


def _norm():
    return nz.normalize_record(SAMPLE)


# ------------------------------------------------------------------ normalize


def test_date_normalization_all_formats():
    for raw in ("2020-09-10T00:00:00.000Z", "2020-09-10", "20200910"):
        assert nz.norm_date(raw)[0] == "2020-09-10"
    assert nz.norm_date("not a date")[0] is None
    assert nz.norm_date(None)[0] is None


def test_package_na_prefix_stripped():
    assert nz.norm_package("n/a:Apache ActiveMQ") == ("Apache ActiveMQ", "N2.r1_strip_na")
    assert nz.norm_package("activemq-broker")[0] == "activemq-broker"
    assert nz.norm_package("n/a")[0] is None


def test_cwe_canonicalized():
    assert nz.norm_cwe(["CWE-022: Path Traversal"])[0] == ["CWE-22"]
    assert nz.norm_cwe(["n/a"])[0] == []


def test_bool_unknown_is_none_not_false():
    assert nz.norm_bool("Known")[0] is True
    assert nz.norm_bool("Unknown")[0] is None
    assert nz.norm_bool("yes")[0] is True
    assert nz.norm_bool("false")[0] is False


@pytest.mark.parametrize("raw,start,end,e_incl,allf", [
    ("prior to 5.15.12", None, "5.15.12", False, False),
    (">=14.3, <14.3.1", "14.3", "14.3.1", False, False),
    ("<= 2.4.48", None, "2.4.48", True, False),
    ("< 2.555.3", None, "2.555.3", False, False),
    ("8.5.1 through 8.5.5", "8.5.1", "8.5.5", True, False),
    ("7.7p1 and earlier", None, "7.7p1", True, False),
    ("2.4.49", "2.4.49", "2.4.49", True, False),
    ("all", None, None, False, True),
    ("Windows RT 8.1", None, None, False, True),
    ("R33", None, None, False, True),
])
def test_version_rules(raw, start, end, e_incl, allf):
    r = nz.parse_version(raw)
    assert r["version_start"] == start, raw
    assert r["version_end"] == end, raw
    assert r["version_end_inclusive"] == e_incl, raw
    assert r["match_all"] is allf, raw
    assert r["rule"], raw


def test_debian_revision_is_not_a_range():
    r = nz.parse_version("1:8.9p1-3ubuntu0.10")
    assert r["version_start"] == "1:8.9p1-3ubuntu0.10"
    assert r["version_end"] == "1:8.9p1-3ubuntu0.10"


def test_prior_to_end_is_exclusive_even_if_source_said_inclusive():
    n = _norm()
    a = n["versions"]["affected"][0]
    assert a["version_end"] == "5.15.12"
    assert a["version_end_inclusive"] is False
    assert a["package"] == "Apache ActiveMQ"


def test_vulnerability_type_from_text_and_cwe():
    n = _norm()
    assert "MITM" in n["vulnerability"]["vulnerability_type"]
    assert "Path Traversal" in n["vulnerability"]["vulnerability_type"]


def test_normalizer_does_not_mutate_input():
    before = json.dumps(SAMPLE, sort_keys=True)
    nz.normalize_record(SAMPLE)
    assert json.dumps(SAMPLE, sort_keys=True) == before


def test_every_normalized_value_carries_a_rule():
    n = _norm()
    for r in n["versions"]["affected"]:
        assert r["rule"].startswith("N3")
    assert n["dates"]["rule"].startswith("N1")


# ---------------------------------------------------------------------- texts


def test_dense_text_no_null_tokens_and_has_identifiers():
    d = tx.build_dense_text(SAMPLE, _norm())
    for bad in ("None", "null", "n/a:"):
        assert bad not in d
    assert "CVE-2020-13920" in d
    assert "Apache ActiveMQ" in d
    assert "5.15.12" in d                       # parsed version, not prose
    assert "prior to" not in d
    assert d.count("Apache ActiveMQ") < 6       # no runaway duplication


def test_dense_text_within_budget():
    long_desc = "x" * 9000
    rec = json.loads(json.dumps(SAMPLE))
    rec["vulnerability"]["description"] = long_desc
    assert len(tx.build_dense_text(rec, _norm())) <= 1700


def test_sparse_text_has_versions_cwe_severity():
    s = tx.build_sparse_text(SAMPLE, _norm())
    for token in ("CVE-2020-13920", "CWE-22", "HIGH", "7.5", "5.15.12",
                  "activemq-broker", "cve_program"):
        assert token in s, token


def test_dense_and_sparse_are_not_identical():
    n = _norm()
    d, s = tx.build_dense_text(SAMPLE, n), tx.build_sparse_text(SAMPLE, n)
    assert d != s
    assert "\n" in d and "\n" not in s


# --------------------------------------------------------------- ids/payload


def test_point_id_stable_and_unique():
    a, b = qs.point_id("CVE-1::nvd::x", "openssh"), qs.point_id("CVE-2::nvd::x", "openssh")
    assert a == qs.point_id("CVE-1::nvd::x", "openssh")
    assert a != b
    # same record_id in a different product folder -> different point (never merged)
    assert a != qs.point_id("CVE-1::nvd::x", "bigip")
    import uuid
    uuid.UUID(a)                                # valid uuid


def test_payload_structure_and_raw_reference():
    path = pathlib.Path("activemq/CVE-2020-13920__activemq__cve_program.json")
    p = qs.build_payload(SAMPLE, _norm(), path)
    assert p["record_id"] == SAMPLE["record_id"]
    assert p["product_key"] == "activemq"
    assert p["raw_ref"].endswith("cve_program.json")
    assert "raw_data" not in json.dumps(p)      # no bulky raw copied in
    assert p["affected_ranges"][0]["version_end"] == "5.15.12"
    assert p["affected_ranges"][0]["version_end_inclusive"] is False
    assert p["cwe"] == ["CWE-22"]
    assert p["ransomware_use"] is None
    assert p["embed_version"]
    assert p["release_versions"] == ["5.15.12"]
    assert p["fixed_version_tokens"] == []      # versions.fixed was empty


def test_payload_ranges_are_structured_not_strings():
    p = qs.build_payload(SAMPLE, _norm(), pathlib.Path("activemq/x.json"))
    r = p["affected_ranges"][0]
    assert isinstance(r, dict) and "version_end_inclusive" in r


# ------------------------------------------------------------------ validation


@pytest.mark.parametrize("mutate,expect_err", [
    (lambda r: r.update(cve_id="not-a-cve"), True),
    (lambda r: r.update(cve_id="CVE-2020-13"), True),   # only 3 digits -> invalid
    (lambda r: r["source"].pop("name"), True),
    (lambda r: r.pop("record_id"), True),
    (lambda r: (r["vulnerability"].update(description=None),
                r.setdefault("embedding_content", {}).update(text="")), True),
    (lambda r: r["vulnerability"].update(component="broker"), False),
])
def test_validate(mutate, expect_err):
    rec = json.loads(json.dumps(SAMPLE))
    mutate(rec)
    err = iq.validate(rec)
    assert bool(err) is expect_err, err


def test_validate_accepts_sample():
    assert iq.validate(SAMPLE) is None
