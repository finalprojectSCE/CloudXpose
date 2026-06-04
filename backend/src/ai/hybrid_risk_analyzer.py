"""Stage 7 — Hybrid Risk Analysis (Static Triage + GenAI Contextualization).

For every EXPOSED bucket that returned an object listing, this module:
  Part A  Static triage against sensitive file patterns (zero LLM cost).
  Part B  If sensitive files ARE found, call Google Gemini for a
          contextualised risk assessment and remediation plan.
"""
from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

logger = logging.getLogger("hybrid_risk_analyzer")

SENSITIVE_PATTERNS: List[str] = [
    ".env", ".pem", "id_rsa", ".sql", ".bak",
    "config.json", "credentials", "password", "secret",
    ".log", ".zip", ".tar.gz", "backup",
]

_DEFAULT_LOW_RESULT: Dict[str, Any] = {
    "risk_level": "LOW",
    "risk_score": 1,
    "summary": "No highly sensitive files detected by static triage.",
    "remediation": ["Review public access policies."],
}

from ..config import get_gemini_models


@dataclass
class BucketRiskAnalysis:
    bucket: str
    sensitive_files_found: List[str] = field(default_factory=list)
    risk_level: str = "LOW"
    risk_score: int = 1
    summary: str = ""
    remediation: List[str] = field(default_factory=list)
    analysis_source: str = "static"


def _static_triage(object_keys: List[str]) -> List[str]:
    """Return file keys that match any sensitive pattern."""
    hits: List[str] = []
    for key in object_keys:
        key_lower = key.lower()
        for pattern in SENSITIVE_PATTERNS:
            if pattern in key_lower:
                hits.append(key)
                break
    return hits


def _parse_gemini_json(raw_text: str) -> Optional[Dict[str, Any]]:
    """Extract the first JSON object from Gemini's response."""
    cleaned = raw_text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    cleaned = cleaned.strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        match = re.search(r"\{[\s\S]*\}", cleaned)
        if match:
            try:
                return json.loads(match.group(0))
            except json.JSONDecodeError:
                pass
    return None


async def _call_gemini(sensitive_files: List[str]) -> Optional[Dict[str, Any]]:
    """Call Google Gemini for contextualised risk analysis."""
    try:
        from google import genai  # type: ignore
    except ImportError:
        logger.warning("google-genai package not installed — skipping AI analysis")
        return None

    api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not api_key:
        try:
            from ..config import get_gemini_key
            api_key = get_gemini_key()
        except Exception:
            pass
    if not api_key:
        logger.warning("Gemini API key not configured — returning static findings only")
        return None

    file_list = "\n".join(f"  - {f}" for f in sensitive_files[:30])
    prompt = (
        "You are a Cloud Security Expert. A public AWS S3 bucket was found "
        "containing the following sensitive files:\n"
        f"{file_list}\n\n"
        "Assess the business impact and security risk.\n"
        "Return ONLY raw, parseable JSON (no markdown formatting, no ```json tags, "
        "no conversational text) matching this exact schema:\n"
        '{\n'
        '  "risk_level": "CRITICAL" | "HIGH" | "MEDIUM",\n'
        '  "risk_score": <int 1-10>,\n'
        '  "summary": "<short 2-sentence impact explanation>",\n'
        '  "remediation": ["<step1>", "<step2>"]\n'
        '}'
    )

    client = genai.Client(api_key=api_key)

    for model_name in get_gemini_models():
        try:
            resp = client.models.generate_content(
                model=model_name,
                contents=[prompt],
            )
            parsed = _parse_gemini_json(resp.text or "")
            if parsed and "risk_level" in parsed:
                parsed["_model_used"] = model_name
                return parsed
            logger.warning("Gemini (%s) returned unparseable response", model_name)
        except Exception as exc:
            logger.warning("Gemini model %s failed: %s", model_name, exc)
            continue

    return None


async def analyze_bucket_risk(
    bucket_name: str,
    object_keys: List[str],
) -> BucketRiskAnalysis:
    """Run the full hybrid analysis for a single exposed bucket."""
    sensitive = _static_triage(object_keys)

    if not sensitive:
        return BucketRiskAnalysis(
            bucket=bucket_name,
            sensitive_files_found=[],
            risk_level=_DEFAULT_LOW_RESULT["risk_level"],
            risk_score=_DEFAULT_LOW_RESULT["risk_score"],
            summary=_DEFAULT_LOW_RESULT["summary"],
            remediation=_DEFAULT_LOW_RESULT["remediation"],
            analysis_source="static",
        )

    ai_result = await _call_gemini(sensitive)

    if ai_result:
        return BucketRiskAnalysis(
            bucket=bucket_name,
            sensitive_files_found=sensitive,
            risk_level=ai_result.get("risk_level", "HIGH"),
            risk_score=int(ai_result.get("risk_score", 7)),
            summary=ai_result.get("summary", "Sensitive files detected."),
            remediation=ai_result.get("remediation", ["Restrict bucket access immediately."]),
            analysis_source=f"genai:{ai_result.get('_model_used', 'gemini')}",
        )

    return BucketRiskAnalysis(
        bucket=bucket_name,
        sensitive_files_found=sensitive,
        risk_level="HIGH",
        risk_score=7,
        summary=f"Static triage found {len(sensitive)} sensitive file(s). AI analysis unavailable.",
        remediation=["Restrict bucket access immediately.", "Rotate any exposed credentials."],
        analysis_source="static-only",
    )
