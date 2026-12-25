r"""Unit tests for version comparison and range matching (core.versions) and for
the range-prefix inheritance rule used when a version string carries a
distro line prefix (e.g. "13.1-49.15" vs a range whose end is "49.15").

A wrong comparator silently misclassifies whole CVE lists (e.g. reading
0.10 < 0.6 as strings, or missing a Debian backport revision).

Run:  .\.venv\Scripts\python.exe -m pytest tests -q
"""
from __future__ import annotations

import pytest

from core.versions import (Range, dpkg_ge, dpkg_le, dpkg_lt, dpkg_vercmp,
                          parse_version_string, ver_lt, vercmp)


# ------------------------------------------------------------------ dpkg vercmp
class TestDpkgVercmp:
    def test_numeric_revision_not_lexicographic(self):
        # the classic trap: string compare says 0.6 > 0.10
        assert dpkg_lt("1:8.9p1-3ubuntu0.6", "1:8.9p1-3ubuntu0.10")

    def test_epoch_dominates(self):
        assert dpkg_lt("8.9p1-1", "1:8.9p1-1")
        assert dpkg_ge("1:8.9p1-1", "2:8.9p1-1") is False

    def test_backport_keeps_upstream_version(self):
        # upstream identical, debian revision decides (Ubuntu backport case)
        assert dpkg_lt("1.18.0-6ubuntu14", "1.18.0-6ubuntu14.4")

    def test_tilde_sorts_before_empty(self):
        assert dpkg_lt("1.0~rc1", "1.0")

    def test_equal_versions(self):
        assert dpkg_vercmp("2.4.49-1", "2.4.49-1") == 0

    def test_letter_vs_digit_segment(self):
        assert dpkg_lt("8.9p1-1", "8.9p1-2")
        assert dpkg_le("8.9p1", "8.9p1-0")


# ---------------------------------------------------------------- generic vercmp
class TestGenericVercmp:
    def test_dotted_numeric(self):
        assert ver_lt("2.4.49", "2.4.50")
        assert vercmp("2.4.49", "2.4.49") == 0

    def test_component_width_differs(self):
        # 1.18 vs 1.2 must compare numerically per component, not as text
        assert ver_lt("1.2.0", "1.18.0")

    def test_trailing_suffix(self):
        assert ver_lt("8.9p1", "9.0p1")
        assert ver_lt("13.1-48.47", "13.1-49")

    def test_long_vs_short_same_prefix(self):
        assert ver_lt("7.10", "7.10.2")

    def test_year_major(self):
        assert ver_lt("2023.11.3", "2024.03.1")


# ------------------------------------------------------------------------ ranges
class TestRange:
    def test_exact(self):
        r = Range(start="2.4.49", end="2.4.49")
        assert r.contains("2.4.49")
        assert not r.contains("2.4.48")
        assert not r.contains("2.4.50")

    def test_exclusive_end(self):
        r = Range(start="7.4.17", start_incl=True, end="7.13.0", end_incl=False)
        assert r.contains("7.12.5")
        assert not r.contains("7.13.0")
        assert r.contains("7.4.17")

    def test_dpkg_range_backport(self):
        r = Range(end="1:8.9p1-3ubuntu0.10", end_incl=False, use_dpkg=True)
        assert r.contains("1:8.9p1-3ubuntu0.6")     # vulnerable
        assert not r.contains("1:8.9p1-3ubuntu0.10")  # patched by Ubuntu

    def test_empty_range_matches_all(self):
        assert Range().contains("1.0")

    def test_missing_version_never_matches(self):
        assert not Range(start="1.0").contains("")

    def test_equals(self):
        assert Range(equals="1.18.0").contains("1.18.0")
        assert not Range(equals="1.18.0").contains("1.18.1")


class TestParseVersionString:
    def test_banner_with_distro_suffix(self):
        assert parse_version_string("8.9p1 Ubuntu-3ubuntu0.6") == ("8.9p1", "3ubuntu0.6")

    def test_dpkg_full(self):
        assert parse_version_string("1:8.9p1-3ubuntu0.10") == ("1:8.9p1", "3ubuntu0.10")

    def test_plain_version(self):
        assert parse_version_string("2.4.49") == ("2.4.49", "")