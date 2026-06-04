"""Unit tests for src/ai/final_reporter.py.

Covers the static fallback report, the empty-findings path, the AI happy
path (with and without an "AWS CLI" delimiter in the model output), and
the AI-failure fallback path.
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

from src.ai.final_reporter import _fallback_report, generate_management_report


class TestFallbackReport:
    def test_counts_exposed_and_sensitive(self) -> None:
        findings = [
            {"is_exposed": True, "has_sensitive_data": True},
            {"is_exposed": True, "has_sensitive_data": False},
            {"is_exposed": False, "has_sensitive_data": True},
            {"is_exposed": False, "has_sensitive_data": False},
        ]
        summary, remediation = _fallback_report(findings)
        assert "4 bucket findings" in summary
        assert "Exposed buckets: 2" in summary
        assert "Sensitive data flags: 2" in summary
        # Remediation must include the block-public-access command.
        assert "put-public-access-block" in remediation
        assert "BlockPublicAcls=true" in remediation

    def test_zero_findings_summary(self) -> None:
        summary, _ = _fallback_report([])
        assert "0 bucket findings" in summary
        assert "Exposed buckets: 0" in summary


class TestGenerateManagementReport:
    def test_empty_findings_short_circuits(self) -> None:
        summary, remediation, source = generate_management_report([])
        assert source == "fallback"
        assert "No findings" in summary
        assert remediation == "aws s3 ls"

    def test_ai_response_split_on_aws_cli_keyword(self) -> None:
        ai_text = (
            "Summary:\n- bucket A is exposed\n- bucket B leaks PII\n\n"
            "AWS CLI Remediation:\naws s3api put-public-access-block --bucket A ..."
        )
        fake_client = MagicMock()
        fake_client.generate.return_value = ai_text.split("\n")
        with patch("src.ai.final_reporter.GeminiClient", return_value=fake_client):
            summary, remediation, source = generate_management_report(
                [{"is_exposed": True}]
            )
        assert source == "ai"
        assert "bucket A is exposed" in summary
        assert "AWS CLI" not in summary  # the header is moved into remediation
        assert remediation.startswith("AWS CLI")
        assert "put-public-access-block" in remediation

    def test_ai_response_without_aws_cli_keyword_uses_default_remediation(self) -> None:
        ai_text = "Just a plain summary, no remediation section."
        fake_client = MagicMock()
        fake_client.generate.return_value = [ai_text]
        with patch("src.ai.final_reporter.GeminiClient", return_value=fake_client):
            summary, remediation, source = generate_management_report(
                [{"is_exposed": True}]
            )
        assert source == "ai"
        assert summary == ai_text
        assert "put-public-access-block" in remediation

    def test_empty_model_response_falls_back(self) -> None:
        fake_client = MagicMock()
        fake_client.generate.return_value = []  # empty lines -> empty text
        with patch("src.ai.final_reporter.GeminiClient", return_value=fake_client):
            summary, remediation, source = generate_management_report(
                [{"is_exposed": True, "has_sensitive_data": True}]
            )
        assert source == "fallback"
        assert "1 bucket findings" in summary
        assert "put-public-access-block" in remediation

    def test_client_exception_falls_back(self) -> None:
        with patch(
            "src.ai.final_reporter.GeminiClient",
            side_effect=RuntimeError("boom"),
        ):
            summary, remediation, source = generate_management_report(
                [{"is_exposed": True}]
            )
        assert source == "fallback"
        assert "1 bucket findings" in summary
        assert "put-public-access-block" in remediation

    def test_generate_method_exception_falls_back(self) -> None:
        fake_client = MagicMock()
        fake_client.generate.side_effect = RuntimeError("api down")
        with patch("src.ai.final_reporter.GeminiClient", return_value=fake_client):
            summary, _, source = generate_management_report(
                [{"is_exposed": True, "has_sensitive_data": True}]
            )
        assert source == "fallback"
        assert "Exposed buckets: 1" in summary
