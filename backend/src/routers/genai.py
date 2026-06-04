from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator
from typing import List

from ..ai.gemini_service import GeminiClient
from ..recon.candidate_generator import generate_deterministic_s3_candidates
from ..validation import (
    TargetValidationError,
    ensure_plain_str,
    validate_fqdn,
)

router = APIRouter(tags=["GenAI"])

_MAX_PROMPT_LENGTH = 4000


class GenAIPayloadRequest(BaseModel):
    domain: str = Field(..., description="Target domain")
    subdomains: List[str] = Field(default_factory=list)
    discovered_bucket_hosts: List[str] = Field(default_factory=list)
    max_items: int = Field(default=50, ge=1, le=200)

    @field_validator("domain", mode="before")
    @classmethod
    def _validate_domain(cls, v: object) -> str:
        try:
            return validate_fqdn(v)
        except TargetValidationError as exc:
            raise ValueError(str(exc)) from exc


class GenAIPayloadResponse(BaseModel):
    generated: List[str]
    source: str
    model: str


class GeminiChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=_MAX_PROMPT_LENGTH)
    max_items: int = Field(default=20, ge=1, le=100)

    @field_validator("prompt", mode="before")
    @classmethod
    def _validate_prompt(cls, v: object) -> str:
        # Reject non-strings / Mongo-operator shapes even though this
        # prompt never touches the DB — defence in depth keeps the
        # contract uniform across endpoints.
        try:
            return ensure_plain_str(v, "prompt")
        except TargetValidationError as exc:
            raise ValueError(str(exc)) from exc


class GeminiChatResponse(BaseModel):
    model: str
    items: List[str]


@router.post("/genai/buckets", response_model=GenAIPayloadResponse)
async def genai_buckets(request: GenAIPayloadRequest):
    """Generate deterministic S3 bucket name candidates."""
    try:
        generated = generate_deterministic_s3_candidates(
            domain=request.domain,
            subdomains=request.subdomains,
            discovered_bucket_hosts=request.discovered_bucket_hosts,
            max_items=request.max_items,
        )
        return GenAIPayloadResponse(
            generated=generated,
            source="deterministic",
            model="osint-wordlist-defaults-v1",
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"GenAI generation failed: {str(e)}")


@router.post("/genai/chat", response_model=GeminiChatResponse)
def gemini_chat(request: GeminiChatRequest):
    """Proxy endpoint to generate content via Gemini."""
    client = GeminiClient()
    items = client.generate(request.prompt, max_items=request.max_items)
    return GeminiChatResponse(model=client.model_name, items=items)


@router.post("/api/generate", response_model=GeminiChatResponse)
def gemini_chat_alias(request: GeminiChatRequest):
    """Alias for /genai/chat (frontend-friendly path)."""
    client = GeminiClient()
    items = client.generate(request.prompt, max_items=request.max_items)
    return GeminiChatResponse(model=client.model_name, items=items)
