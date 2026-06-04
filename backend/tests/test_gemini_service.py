"""Unit tests for src/ai/gemini_service.py.

Mocks the underlying google-genai SDK so we can verify the wrapper's
contract: missing API key → 500, empty prompt → 400, SDK error → 502,
and the happy-path line cleaning / max_items truncation logic.
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from src.ai.gemini_service import GeminiClient


def _build_client_with_response(text: str) -> GeminiClient:
    """Construct a GeminiClient whose SDK is patched to return the given text."""
    with patch(
        "src.ai.gemini_service.get_gemini_key", return_value="fake-key"
    ), patch("src.ai.gemini_service.genai") as fake_genai:
        fake_sdk_client = MagicMock()
        fake_sdk_client.models.generate_content.return_value = MagicMock(text=text)
        fake_genai.Client.return_value = fake_sdk_client
        client = GeminiClient()
    # Re-attach the patched response for use in the test.
    client.client = fake_sdk_client  # type: ignore[assignment]
    return client


class TestGeminiClientInit:
    def test_missing_api_key_raises_500(self) -> None:
        with patch("src.ai.gemini_service.get_gemini_key", return_value=None):
            with pytest.raises(HTTPException) as exc:
                GeminiClient()
        assert exc.value.status_code == 500
        assert "key" in str(exc.value.detail).lower()

    def test_blank_api_key_treated_as_missing(self) -> None:
        with patch("src.ai.gemini_service.get_gemini_key", return_value=""):
            with pytest.raises(HTTPException) as exc:
                GeminiClient()
        assert exc.value.status_code == 500

    def test_successful_init_uses_configured_model(self) -> None:
        with patch(
            "src.ai.gemini_service.get_gemini_key", return_value="k"
        ), patch("src.ai.gemini_service.genai") as fake_genai:
            fake_genai.Client.return_value = MagicMock()
            client = GeminiClient(model="custom-model")
        assert client.model_name == "custom-model"
        assert client.api_key == "k"
        fake_genai.Client.assert_called_once_with(api_key="k")


class TestGeminiClientGenerate:
    def test_empty_prompt_raises_400(self) -> None:
        client = _build_client_with_response("ignored")
        with pytest.raises(HTTPException) as exc:
            client.generate("   \n\t ")
        assert exc.value.status_code == 400

    def test_strips_blank_lines_and_whitespace(self) -> None:
        client = _build_client_with_response(
            "  line one  \n\n\n  line two\n   \nline three\n"
        )
        result = client.generate("anything")
        assert result == ["line one", "line two", "line three"]

    def test_respects_max_items(self) -> None:
        text = "\n".join(f"item-{i}" for i in range(20))
        client = _build_client_with_response(text)
        result = client.generate("prompt", max_items=5)
        assert len(result) == 5
        assert result == [f"item-{i}" for i in range(5)]

    def test_handles_none_text(self) -> None:
        # SDK can return text=None; wrapper treats as empty.
        client = _build_client_with_response(None)  # type: ignore[arg-type]
        result = client.generate("prompt")
        assert result == []

    def test_sdk_exception_wrapped_as_502(self) -> None:
        client = _build_client_with_response("ignored")
        client.client.models.generate_content.side_effect = RuntimeError("upstream boom")
        with pytest.raises(HTTPException) as exc:
            client.generate("anything")
        assert exc.value.status_code == 502
        assert "Gemini generation failed" in str(exc.value.detail)

    def test_passes_prompt_and_model_to_sdk(self) -> None:
        client = _build_client_with_response("ok")
        client.model_name = "gemini-test-model"
        client.generate("my-prompt-here")
        call_kwargs = client.client.models.generate_content.call_args.kwargs
        assert call_kwargs["model"] == "gemini-test-model"
        assert any("my-prompt-here" in str(c) for c in call_kwargs["contents"])
