"""Unit tests for src/recon/target_scope.py.

The four public helpers (normalize_target_host, extract_base_keyword,
build_target_aliases, is_host_in_target_scope) are the foundation of the
recon pipeline's scope gating — every other module trusts their output.
"""
from __future__ import annotations

import pytest

from src.recon.target_scope import (
    build_target_aliases,
    extract_base_keyword,
    is_host_in_target_scope,
    normalize_target_host,
)


class TestNormalizeTargetHost:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("Example.COM", "example.com"),
            ("https://www.example.com/path?q=1", "www.example.com"),
            ("http://Example.com:8080", "example.com"),
            ("example.com.", "example.com"),
            ("  example.com  ", "example.com"),
            ("", ""),
            (None, ""),
        ],
    )
    def test_normalization(self, raw, expected) -> None:
        assert normalize_target_host(raw) == expected


class TestExtractBaseKeyword:
    @pytest.mark.parametrize(
        "target,expected",
        [
            ("google.com", "google"),
            ("www.google.com", "google"),
            ("m.google.com", "google"),
            ("google.co.il", "google"),
            ("api.google.co.uk", "google"),
            ("https://www.example.org/foo", "example"),
            ("singlelabel", "singlelabel"),
            ("", ""),
        ],
    )
    def test_extraction(self, target, expected) -> None:
        assert extract_base_keyword(target) == expected

    def test_handles_two_letter_tld_with_common_sld(self) -> None:
        # 'co.il' is a known compound suffix → base should be 'flaws'.
        assert extract_base_keyword("flaws.co.il") == "flaws"

    def test_does_not_strip_three_letter_tld(self) -> None:
        # 'foo.bar.com' — 'bar' is not a known compound SLD; base = 'bar'.
        assert extract_base_keyword("foo.bar.com") == "bar"

    def test_sanitizes_special_chars(self) -> None:
        # Underscores and other characters get squashed to hyphens.
        assert extract_base_keyword("weird_name.com") == "weird-name"


class TestBuildTargetAliases:
    def test_returns_distinct_aliases(self) -> None:
        aliases = build_target_aliases("www.flaws.cloud")
        # Both the sanitized host and base keyword must appear. The dotted
        # host is sanitized (dots → hyphens), so the two added forms collapse.
        assert "flaws" in aliases
        assert "www-flaws-cloud" in aliases
        assert len(aliases) == len(set(aliases))  # no duplicates

    def test_empty_target_returns_empty_list(self) -> None:
        assert build_target_aliases("") == []

    def test_single_label_target(self) -> None:
        aliases = build_target_aliases("intranet")
        assert "intranet" in aliases

    def test_deduplicates_when_base_equals_host(self) -> None:
        # 'foo' has base 'foo' and host 'foo' — only one entry expected.
        aliases = build_target_aliases("foo")
        assert aliases.count("foo") == 1


class TestIsHostInTargetScope:
    @pytest.mark.parametrize(
        "host,target,expected",
        [
            ("flaws.cloud", "flaws.cloud", True),
            ("api.flaws.cloud", "flaws.cloud", True),
            ("deep.nested.flaws.cloud", "flaws.cloud", True),
            ("Flaws.Cloud.", "flaws.cloud", True),  # case + trailing dot
            ("notflaws.cloud", "flaws.cloud", False),
            ("flaws.cloud.evil.com", "flaws.cloud", False),
            ("", "flaws.cloud", False),
            ("flaws.cloud", "", False),
            ("flaws.cloud", "https://flaws.cloud/path", True),  # target may be URL
        ],
    )
    def test_scope_check(self, host, target, expected) -> None:
        assert is_host_in_target_scope(host, target) is expected
