"""Gemini API service wrapper using the google-genai SDK."""
from typing import List

from fastapi import HTTPException
from google import genai  # type: ignore

from ..config import get_gemini_key


class GeminiClient:
    def __init__(self, model: str = "gemini-flash-latest"):
        self.api_key = get_gemini_key()
        if not self.api_key:
            raise HTTPException(
                status_code=500,
                detail="Gemini API key missing. Set GOOGLE_API_KEY (preferred) or GEMINI_API_KEY.",
            )
        try:
            self.client = genai.Client(api_key=self.api_key)
        except Exception as exc:  # pragma: no cover - configuration errors
            raise HTTPException(
                status_code=500,
                detail=f"Failed to create Gemini client: {exc}",
            ) from exc
        self.model_name = model

    def generate(self, prompt: str, max_items: int = 50) -> List[str]:
        """
        Generate text lines using Gemini. Returns cleaned, non-empty lines.
        """
        if not prompt.strip():
            raise HTTPException(status_code=400, detail="Prompt cannot be empty")
        try:
            resp = self.client.models.generate_content(
                model=self.model_name,
                contents=[
                    "You generate concise results; return one item per line.",
                    prompt,
                ],
            )
            text = resp.text or ""
            lines = [line.strip() for line in text.splitlines() if line.strip()]
            return lines[:max_items]
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail=f"Gemini generation failed: {exc}",
            ) from exc

