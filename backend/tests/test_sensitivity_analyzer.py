"""Unit tests for src/dlp/sensitivity_analyzer.py.

Covers the core DLP regex engine, the public analyze_sensitivity entrypoint,
the safe_decode utility, and the regex set itself (positive + negative cases
for each MITRE-mapped pattern category).
"""
from __future__ import annotations

from unittest.mock import patch

import pytest

from src.dlp.sensitivity_analyzer import (
    DLP_RULES,
    MitreTag,
    SensitivityResult,
    _analyze_with_regex,
    analyze_sensitivity,
    safe_decode,
)


# ---------------------------------------------------------------------------
# safe_decode
# ---------------------------------------------------------------------------
class TestSafeDecode:
    def test_returns_none_for_empty_bytes(self) -> None:
        assert safe_decode(b"") is None

    def test_decodes_clean_utf8(self) -> None:
        assert safe_decode(b"hello world") == "hello world"

    def test_decodes_utf8_unicode(self) -> None:
        assert safe_decode("café — naïve".encode("utf-8")) == "café — naïve"

    def test_returns_replacement_for_partial_garbage(self) -> None:
        # Mostly valid UTF-8 with a single bad byte — should decode with replacement.
        data = b"hello\xffworld"
        result = safe_decode(data)
        assert result is not None
        assert "hello" in result and "world" in result

    def test_returns_none_for_highly_binary_content(self) -> None:
        # Lots of invalid UTF-8 bytes -> too many replacement characters -> None.
        data = b"\xff\xfe\xfd\xfc" * 100
        assert safe_decode(data) is None


# ---------------------------------------------------------------------------
# _analyze_with_regex — direct tests of the regex rule engine
# ---------------------------------------------------------------------------
class TestAnalyzeWithRegex:
    def test_empty_input_returns_no_tags(self) -> None:
        assert _analyze_with_regex("") == []
        assert _analyze_with_regex("   \n\t  ") == []

    def test_aws_access_key_detected(self) -> None:
        tags = _analyze_with_regex("AKIAIOSFODNN7EXAMPLE")
        names = [t.pattern_name for t in tags]
        assert "aws_access_key_id" in names

    def test_aws_key_in_line_detected(self) -> None:
        tags = _analyze_with_regex('aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"')
        names = [t.pattern_name for t in tags]
        assert "aws_key_in_line" in names

    def test_google_api_key_detected(self) -> None:
        text = "Key: AIzaSyDxVlAabCDeFgHiJkLmNoPqRsTuVwXyZ12"
        tags = _analyze_with_regex(text)
        names = [t.pattern_name for t in tags]
        assert "google_api_key" in names

    def test_bearer_token_detected(self) -> None:
        tags = _analyze_with_regex("Authorization: Bearer abcdefghijklmnopqrstuvwxyz12345")
        names = [t.pattern_name for t in tags]
        assert "bearer_token" in names

    def test_private_key_pem_detected(self) -> None:
        for header in (
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
        ):
            tags = _analyze_with_regex(header)
            names = [t.pattern_name for t in tags]
            assert "private_key_pem" in names, f"failed for {header!r}"

    def test_mongodb_connection_string_detected(self) -> None:
        tags = _analyze_with_regex("mongodb+srv://user:pass@cluster.mongodb.net/mydb")
        names = [t.pattern_name for t in tags]
        assert "connection_string_mongodb" in names

    def test_postgres_connection_string_detected(self) -> None:
        tags = _analyze_with_regex("postgresql://admin:secret@db.example.com:5432/app")
        names = [t.pattern_name for t in tags]
        assert "connection_string_postgres" in names

    def test_email_detected(self) -> None:
        tags = _analyze_with_regex("contact me at jane.doe+test@example.co.uk")
        names = [t.pattern_name for t in tags]
        assert "email" in names

    def test_phone_us_detected(self) -> None:
        tags = _analyze_with_regex("Call (415) 555-1234 anytime")
        names = [t.pattern_name for t in tags]
        assert "phone_us" in names

    def test_ssn_like_detected(self) -> None:
        tags = _analyze_with_regex("SSN: 123-45-6789")
        names = [t.pattern_name for t in tags]
        assert "ssn_like" in names

    def test_clean_text_produces_no_matches(self) -> None:
        # Plain prose, no creds, no PII.
        tags = _analyze_with_regex("The quick brown fox jumps over the lazy dog.")
        # email/phone/ssn etc. should not fire on prose. Filter out tags that did fire.
        assert tags == [], f"unexpected matches: {[t.pattern_name for t in tags]}"

    def test_tag_carries_mitre_metadata(self) -> None:
        tags = _analyze_with_regex("AKIAIOSFODNN7EXAMPLE")
        aws = next(t for t in tags if t.pattern_name == "aws_access_key_id")
        assert aws.mitre_technique_id == "T1552"
        assert "Credential Access" in aws.mitre_tactic
        assert isinstance(aws, MitreTag)

    def test_multiple_patterns_in_single_text(self) -> None:
        text = (
            "email: foo@bar.com\n"
            "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
            "mongodb://u:p@host/db\n"
        )
        names = {t.pattern_name for t in _analyze_with_regex(text)}
        assert {"email", "aws_access_key_id", "connection_string_mongodb"}.issubset(names)


# ---------------------------------------------------------------------------
# analyze_sensitivity — public API
# ---------------------------------------------------------------------------
class TestAnalyzeSensitivity:
    def test_no_text_returns_negative_result(self) -> None:
        result = analyze_sensitivity("", use_genai=False, log_detail=False)
        assert isinstance(result, SensitivityResult)
        assert result.has_sensitive_data is False
        assert result.matched_categories == []
        assert result.mitre_tags == []

    def test_regex_match_returns_positive_result_without_genai(self) -> None:
        text = "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"
        result = analyze_sensitivity(text, use_genai=False, log_detail=False)
        assert result.has_sensitive_data is True
        assert "aws_key_in_line" in result.matched_categories or "aws_access_key_id" in result.matched_categories
        assert len(result.mitre_tags) >= 1
        assert all(isinstance(t, MitreTag) for t in result.mitre_tags)
        assert result.sensitivity_reason.startswith("Matched patterns:")

    def test_regex_short_circuits_before_genai(self) -> None:
        """If regex matches, the GenAI fallback must not be called."""
        text = "AKIAIOSFODNN7EXAMPLE"
        with patch(
            "src.dlp.sensitivity_analyzer._classify_with_genai"
        ) as mock_genai:
            result = analyze_sensitivity(text, use_genai=True, log_detail=False)
        mock_genai.assert_not_called()
        assert result.has_sensitive_data is True

    def test_genai_called_when_regex_misses(self) -> None:
        text = "The quick brown fox jumps over the lazy dog."
        with patch(
            "src.dlp.sensitivity_analyzer._classify_with_genai",
            return_value=SensitivityResult(
                has_sensitive_data=True,
                sensitivity_reason="GenAI flagged it",
                matched_categories=["genai"],
                mitre_tags=[],
            ),
        ) as mock_genai:
            result = analyze_sensitivity(text, use_genai=True, log_detail=False)
        mock_genai.assert_called_once()
        assert result.has_sensitive_data is True
        assert result.matched_categories == ["genai"]

    def test_genai_skipped_when_use_genai_false(self) -> None:
        text = "completely innocuous text without anything interesting"
        with patch(
            "src.dlp.sensitivity_analyzer._classify_with_genai"
        ) as mock_genai:
            result = analyze_sensitivity(text, use_genai=False, log_detail=False)
        mock_genai.assert_not_called()
        assert result.has_sensitive_data is False

    def test_genai_skipped_for_whitespace_only_text(self) -> None:
        with patch(
            "src.dlp.sensitivity_analyzer._classify_with_genai"
        ) as mock_genai:
            result = analyze_sensitivity("   \n\t  ", use_genai=True, log_detail=False)
        mock_genai.assert_not_called()
        assert result.has_sensitive_data is False

    def test_genai_returning_none_falls_through_to_negative(self) -> None:
        text = "harmless content"
        with patch(
            "src.dlp.sensitivity_analyzer._classify_with_genai",
            return_value=None,
        ):
            result = analyze_sensitivity(text, use_genai=True, log_detail=False)
        assert result.has_sensitive_data is False
        assert result.sensitivity_reason == "No sensitive data detected in sampled content."

    def test_file_samples_logged_when_log_detail_true(self, capsys: pytest.CaptureFixture[str]) -> None:
        analyze_sensitivity(
            "",
            use_genai=False,
            file_samples=[("bucket/key.txt", 123)],
            log_detail=True,
        )
        err = capsys.readouterr().err
        assert "bucket/key.txt" in err
        assert "[DLP]" in err

    def test_file_samples_not_logged_when_log_detail_false(self, capsys: pytest.CaptureFixture[str]) -> None:
        analyze_sensitivity(
            "AKIAIOSFODNN7EXAMPLE",
            use_genai=False,
            file_samples=[("bucket/key.txt", 123)],
            log_detail=False,
        )
        err = capsys.readouterr().err
        assert "bucket/key.txt" not in err


# ---------------------------------------------------------------------------
# DLP_RULES integrity
# ---------------------------------------------------------------------------
class TestDLPRulesIntegrity:
    def test_every_rule_has_mitre_metadata(self) -> None:
        for name, rule in DLP_RULES.items():
            assert rule.mitre_tactic, f"{name} missing tactic"
            assert rule.mitre_technique_id.startswith("T"), f"{name} bad technique id"
            assert rule.mitre_technique_name, f"{name} missing technique name"

    def test_every_rule_pattern_is_compiled(self) -> None:
        import re

        for name, rule in DLP_RULES.items():
            assert isinstance(rule.pattern, re.Pattern), f"{name} not compiled"
