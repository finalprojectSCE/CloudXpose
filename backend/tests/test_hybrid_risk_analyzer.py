"""Unit tests for src/ai/hybrid_risk_analyzer.py.

Covers the static-triage pattern matcher, the Gemini JSON parser
(critical for handling the model's various response formats), and the
public analyze_bucket_risk orchestration including fallback behaviour
when the AI call fails or returns nothing.
"""
from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from src.ai.hybrid_risk_analyzer import (
    BucketRiskAnalysis,
    SENSITIVE_PATTERNS,
    _parse_gemini_json,
    _static_triage,
    analyze_bucket_risk,
)


# ---------------------------------------------------------------------------
# _static_triage
# ---------------------------------------------------------------------------
class TestStaticTriage:
    def test_no_keys_returns_empty(self) -> None:
        assert _static_triage([]) == []

    def test_no_match_returns_empty(self) -> None:
        keys = ["index.html", "logo.png", "robots.txt", "favicon.ico"]
        assert _static_triage(keys) == []

    def test_matches_dotenv(self) -> None:
        assert _static_triage(["app/.env"]) == ["app/.env"]

    def test_case_insensitive_match(self) -> None:
        # Uppercase variant must still match — triage lowercases internally.
        assert _static_triage(["BACKUP/Config.JSON"]) == ["BACKUP/Config.JSON"]

    def test_pem_and_id_rsa_caught(self) -> None:
        keys = ["keys/server.pem", "users/admin/id_rsa", "ok.html"]
        hits = _static_triage(keys)
        assert "keys/server.pem" in hits
        assert "users/admin/id_rsa" in hits
        assert "ok.html" not in hits

    def test_each_key_counted_once_even_if_multiple_patterns_match(self) -> None:
        # 'secrets.bak' contains both 'secret' and '.bak' — should appear once.
        hits = _static_triage(["secrets.bak"])
        assert hits == ["secrets.bak"]

    def test_preserves_input_casing_in_output(self) -> None:
        # _static_triage matches on lowercased copy but returns the original key.
        assert _static_triage(["PROD/.ENV"]) == ["PROD/.ENV"]

    def test_all_known_patterns_match_their_canonical_form(self) -> None:
        for pat in SENSITIVE_PATTERNS:
            key = f"some/path/{pat}-file"
            assert _static_triage([key]) == [key], f"pattern {pat!r} did not self-match"


# ---------------------------------------------------------------------------
# _parse_gemini_json
# ---------------------------------------------------------------------------
class TestParseGeminiJson:
    def test_parses_clean_json(self) -> None:
        raw = '{"risk_level": "HIGH", "risk_score": 8}'
        assert _parse_gemini_json(raw) == {"risk_level": "HIGH", "risk_score": 8}

    def test_strips_markdown_fence(self) -> None:
        raw = '```json\n{"risk_level": "HIGH"}\n```'
        assert _parse_gemini_json(raw) == {"risk_level": "HIGH"}

    def test_strips_plain_fence(self) -> None:
        raw = '```\n{"risk_level": "MEDIUM"}\n```'
        assert _parse_gemini_json(raw) == {"risk_level": "MEDIUM"}

    def test_extracts_json_from_conversational_wrapping(self) -> None:
        raw = (
            "Sure, here is my assessment:\n"
            '{"risk_level": "CRITICAL", "risk_score": 10}\n'
            "Let me know if you need anything else."
        )
        result = _parse_gemini_json(raw)
        assert result == {"risk_level": "CRITICAL", "risk_score": 10}

    def test_extracts_json_with_nested_objects(self) -> None:
        raw = 'noise {"a": 1, "b": {"c": 2}} more noise'
        assert _parse_gemini_json(raw) == {"a": 1, "b": {"c": 2}}

    def test_returns_none_for_unparseable_text(self) -> None:
        assert _parse_gemini_json("totally not json") is None

    def test_returns_none_for_empty_string(self) -> None:
        assert _parse_gemini_json("") is None


# ---------------------------------------------------------------------------
# analyze_bucket_risk
# ---------------------------------------------------------------------------
class TestAnalyzeBucketRisk:
    @pytest.mark.asyncio
    async def test_returns_low_when_no_sensitive_files(self) -> None:
        result = await analyze_bucket_risk("my-bucket", ["index.html", "logo.png"])
        assert isinstance(result, BucketRiskAnalysis)
        assert result.bucket == "my-bucket"
        assert result.risk_level == "LOW"
        assert result.risk_score == 1
        assert result.sensitive_files_found == []
        assert result.analysis_source == "static"

    @pytest.mark.asyncio
    async def test_uses_ai_result_when_available(self) -> None:
        ai_payload = {
            "risk_level": "CRITICAL",
            "risk_score": 10,
            "summary": "Massive exposure.",
            "remediation": ["Lock bucket", "Rotate keys"],
            "_model_used": "gemini-flash-latest",
        }
        with patch(
            "src.ai.hybrid_risk_analyzer._call_gemini",
            new=AsyncMock(return_value=ai_payload),
        ):
            result = await analyze_bucket_risk("b1", ["secrets/.env", "ok.html"])
        assert result.risk_level == "CRITICAL"
        assert result.risk_score == 10
        assert result.summary == "Massive exposure."
        assert result.remediation == ["Lock bucket", "Rotate keys"]
        assert result.sensitive_files_found == ["secrets/.env"]
        assert result.analysis_source == "genai:gemini-flash-latest"

    @pytest.mark.asyncio
    async def test_falls_back_to_static_high_when_ai_unavailable(self) -> None:
        with patch(
            "src.ai.hybrid_risk_analyzer._call_gemini",
            new=AsyncMock(return_value=None),
        ):
            result = await analyze_bucket_risk("b1", ["dump.sql", "ok.html"])
        assert result.risk_level == "HIGH"
        assert result.risk_score == 7
        assert result.sensitive_files_found == ["dump.sql"]
        assert result.analysis_source == "static-only"
        assert "Restrict bucket access immediately." in result.remediation

    @pytest.mark.asyncio
    async def test_ai_result_defaults_applied_for_missing_fields(self) -> None:
        # Gemini sometimes omits fields — verify safe defaults.
        ai_payload = {"risk_score": "8"}  # also tests int coercion of string score
        with patch(
            "src.ai.hybrid_risk_analyzer._call_gemini",
            new=AsyncMock(return_value=ai_payload),
        ):
            result = await analyze_bucket_risk("b1", ["secrets/.env"])
        assert result.risk_level == "HIGH"  # default
        assert result.risk_score == 8
        assert result.summary == "Sensitive files detected."  # default
        assert result.remediation == ["Restrict bucket access immediately."]
        assert result.analysis_source == "genai:gemini"  # default model label
