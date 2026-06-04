"""Configuration management with pydantic-settings and google-genai."""

from __future__ import annotations

from pathlib import Path
from typing import Optional, List, Any, Iterable

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from google import genai  # google-genai package


def _debug_print(message: str) -> None:
    """
    Lightweight debug logger for config-level diagnostics.
    Avoids printing full secrets; only indicates presence/length.
    """
    print(f"[config-debug] {message}")


# Base directory resolved to backend/ (one level above src/)
BASE_DIR = Path(__file__).resolve().parent.parent


def _find_env_file(candidates: Iterable[Path]) -> Path:
    for p in candidates:
        if p.is_file():
            _debug_print(f"Resolved .env at: {p}")
            return p
    # default to backend/.env even if missing
    fallback = BASE_DIR / ".env"
    _debug_print(f".env not found in candidates, using fallback: {fallback}")
    return fallback


ENV_FILE_CANDIDATES = [
    BASE_DIR / ".env",            # backend/.env
    BASE_DIR.parent / ".env",     # repo root .env
    Path.cwd() / ".env",          # current working dir
]
ENV_FILE = _find_env_file(ENV_FILE_CANDIDATES)
_debug_print(f"Final .env path: {ENV_FILE} (exists={ENV_FILE.is_file()})")


class Settings(BaseSettings):
    """Application settings loaded from environment variables and backend/.env"""

    # Pydantic Settings config (Pydantic v2)
    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Database
    mongo_uri: Optional[str] = Field(default=None, alias="MONGO_URI")

    # API Keys
    openai_api_key: Optional[str] = Field(default=None, alias="OPENAI_API_KEY")
    gemini_api_key: Optional[str] = Field(default=None, alias="GEMINI_API_KEY")
    google_api_key: Optional[str] = Field(default=None, alias="GOOGLE_API_KEY")
    shodan_api_key: Optional[str] = Field(default=None, alias="SHODAN_API_KEY")
    chaos_api_key: Optional[str] = Field(default=None, alias="CHAOS_API_KEY")

    # Gemini model selection (primary, with comma-separated fallbacks).
    # Overridable via GEMINI_MODEL env var without touching code.
    gemini_model: str = Field(
        default="gemini-2.5-flash,gemini-1.5-flash",
        alias="GEMINI_MODEL",
    )
    # Separate model used by the Kappa/token-audit replay so changes to
    # the production model don't invalidate the audit baseline.
    gemini_audit_model: str = Field(
        default="gemini-2.0-flash",
        alias="GEMINI_AUDIT_MODEL",
    )

    # Performance Settings
    max_threads: int = Field(default=500, alias="MAX_THREADS", ge=1, le=1000)
    request_timeout: int = Field(default=10, alias="REQUEST_TIMEOUT", ge=1, le=60)

    # DNS Resolution Settings
    dns_timeout: int = Field(default=5, alias="DNS_TIMEOUT", ge=1, le=30)
    dns_retries: int = Field(default=3, alias="DNS_RETRIES", ge=1, le=5)

    # Server Settings
    host: str = Field(default="127.0.0.1", alias="HOST")
    port: int = Field(default=8010, alias="PORT", ge=1, le=65535)

    # CORS
    cors_origins: List[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ],
        alias="CORS_ORIGINS",
    )

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _parse_cors_origins(cls, v: Any) -> Any:
        """
        Allow CORS_ORIGINS to be provided as:
        - a JSON-like list string: ["http://a","http://b"]
        - a comma-separated string: http://a,http://b
        - already a list
        """
        if v is None:
            return v
        if isinstance(v, list):
            return v
        if isinstance(v, str):
            s = v.strip()
            if not s:
                return []
            # Try JSON list
            if s.startswith("[") and s.endswith("]"):
                try:
                    import json
                    parsed = json.loads(s)
                    if isinstance(parsed, list):
                        return [str(x).strip() for x in parsed if str(x).strip()]
                except Exception:
                    pass
            # Fallback: comma-separated
            return [x.strip() for x in s.split(",") if x.strip()]
        return v


# Global settings instance
settings = Settings()


def get_gemini_key() -> Optional[str]:
    """
    Prefer GOOGLE_API_KEY (if you use that naming), fallback to GEMINI_API_KEY.
    """
    key = settings.google_api_key or settings.gemini_api_key
    key = key.strip() if key else None
    _debug_print(f"GEMINI key present: {bool(key)} (length={len(key) if key else 0})")
    return key


def get_openai_key() -> Optional[str]:
    key = settings.openai_api_key
    return key.strip() if key else None


def get_gemini_models() -> List[str]:
    """Return the configured Gemini model chain.

    Comma-separated so callers can try the primary model first and fall
    back to an older revision without hard-coding the list in N places.
    """
    raw = (settings.gemini_model or "").strip()
    if not raw:
        return ["gemini-2.5-flash"]
    return [m.strip() for m in raw.split(",") if m.strip()]


def get_gemini_client() -> genai.Client:
    """
    Create a Gemini Client using the configured key if present.
    If no key is set, Client() will rely on environment variables (but you should set one).
    """
    key = get_gemini_key()
    _debug_print(f"Initializing Gemini Client with explicit key: {bool(key)}")
    client = genai.Client(api_key=key) if key else genai.Client()
    try:
        models = client.models.list()
        _debug_print(f"Gemini models list count: {len(list(models))}")
    except Exception as exc:
        _debug_print(f"Gemini models.list failed: {exc}")
    return client


# Cloud provider indicators for CNAME analysis
CLOUD_INDICATORS = {
    "aws": [
        "s3.amazonaws.com",
        "s3-website",
        "cloudfront.net",
        "amazonaws.com",
        "elb.amazonaws.com",
    ],
    "azure": [
        "blob.core.windows.net",
        "azurewebsites.net",
        "cloudapp.azure.com",
        "azureedge.net",
    ],
    "gcp": [
        "storage.googleapis.com",
        "appspot.com",
        "cloudfunctions.net",
        "run.app",
    ],
}


def get_cloud_provider(cname: str) -> Optional[str]:
    """
    Identify cloud provider from CNAME record.

    Args:
        cname: CNAME target string

    Returns:
        Provider name ("AWS", "Azure", "GCP") or None
    """
    cname_lower = (cname or "").lower()

    for indicator in CLOUD_INDICATORS["aws"]:
        if indicator in cname_lower:
            return "AWS"

    for indicator in CLOUD_INDICATORS["azure"]:
        if indicator in cname_lower:
            return "Azure"

    for indicator in CLOUD_INDICATORS["gcp"]:
        if indicator in cname_lower:
            return "GCP"

    return None
