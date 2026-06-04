"""
Phase 2: Data sensitivity analysis (DLP) with MITRE ATT&CK mapping.

Each regex rule is mapped to MITRE ATT&CK tactic/technique metadata.
Logs include MITRE IDs alongside alerts (without printing secret values).
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class PatternRule:
    """One DLP regex rule + MITRE mapping."""
    pattern: re.Pattern[str]
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique_name: str


@dataclass(frozen=True)
class MitreTag:
    """Structured MITRE tag returned in API."""
    pattern_name: str
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique_name: str


# MITRE ATT&CK mappings (Cloud-focused usage)
# NOTE: Technique mappings for DLP signals are heuristic mappings to ATT&CK semantics.
DLP_RULES: Dict[str, PatternRule] = {
    # Cloud credentials -> Credential Access / Unsecured Credentials
    "aws_access_key_id": PatternRule(
        pattern=re.compile(r"(?:AKIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{12,20}", re.IGNORECASE),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    "aws_secret_access_key": PatternRule(
        pattern=re.compile(r"[A-Za-z0-9/+=]{40}"),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    "aws_key_in_line": PatternRule(
        pattern=re.compile(r"(?i)aws_access_key_id\s*[:=]\s*['\"]?(AKIA[A-Z0-9]{16})['\"]?"),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    "aws_secret_in_line": PatternRule(
        pattern=re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}"),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    "azure_connection_string": PatternRule(
        pattern=re.compile(r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[^;]+", re.IGNORECASE),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    "azure_account_key": PatternRule(
        pattern=re.compile(r"(?i)AccountKey\s*[:=]\s*['\"]?([A-Za-z0-9+/=]{40,120})['\"]?"),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    "google_api_key": PatternRule(
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    "generic_api_key": PatternRule(
        pattern=re.compile(r"(?i)(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-]{20,})['\"]?"),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    "bearer_token": PatternRule(
        pattern=re.compile(r"\bbearer\s+[a-zA-Z0-9_\-.]{20,}\b", re.IGNORECASE),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    "generic_secret": PatternRule(
        pattern=re.compile(r"(?i)(?:secret|password|passwd|pwd|token)\s*[:=]\s*['\"]?[^\s'\"]{6,}"),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    # Cryptographic keys -> Credential Access / Unsecured Credentials
    "private_key_pem": PatternRule(
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", re.IGNORECASE),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    "ssh_private_key": PatternRule(
        pattern=re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----", re.IGNORECASE),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    "pgp_private_key": PatternRule(
        pattern=re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----", re.IGNORECASE),
        mitre_tactic="Credential Access (TA0006)",
        mitre_technique_id="T1552",
        mitre_technique_name="Unsecured Credentials",
    ),
    # DB connection strings -> Discovery / System Information Discovery
    "connection_string_mongodb": PatternRule(
        pattern=re.compile(r"mongodb(?:\+srv)?://[^\s'\"]+", re.IGNORECASE),
        mitre_tactic="Discovery (TA0007)",
        mitre_technique_id="T1082",
        mitre_technique_name="System Information Discovery",
    ),
    "connection_string_mysql": PatternRule(
        pattern=re.compile(r"mysql://[^\s'\"]+", re.IGNORECASE),
        mitre_tactic="Discovery (TA0007)",
        mitre_technique_id="T1082",
        mitre_technique_name="System Information Discovery",
    ),
    "connection_string_postgres": PatternRule(
        pattern=re.compile(r"postgres(?:ql)?://[^\s'\"]+", re.IGNORECASE),
        mitre_tactic="Discovery (TA0007)",
        mitre_technique_id="T1082",
        mitre_technique_name="System Information Discovery",
    ),
    "connection_string_redis": PatternRule(
        pattern=re.compile(r"redis://[^\s'\"]+", re.IGNORECASE),
        mitre_tactic="Discovery (TA0007)",
        mitre_technique_id="T1082",
        mitre_technique_name="System Information Discovery",
    ),
    "connection_string_amqp": PatternRule(
        pattern=re.compile(r"amqp[s]?://[^\s'\"]+", re.IGNORECASE),
        mitre_tactic="Discovery (TA0007)",
        mitre_technique_id="T1082",
        mitre_technique_name="System Information Discovery",
    ),
    "database_password": PatternRule(
        pattern=re.compile(r"(?i)(?:database|db)[_\s]*(?:password|pass)\s*[:=]\s*['\"]?[^\s'\"]{6,}['\"]?"),
        mitre_tactic="Discovery (TA0007)",
        mitre_technique_id="T1082",
        mitre_technique_name="System Information Discovery",
    ),
    # PII -> Collection / Data from Cloud Storage Object
    "email": PatternRule(
        pattern=re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
        mitre_tactic="Collection (TA0009)",
        mitre_technique_id="T1530",
        mitre_technique_name="Data from Cloud Storage Object",
    ),
    "phone_us": PatternRule(
        pattern=re.compile(r"\b(?:\+1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b"),
        mitre_tactic="Collection (TA0009)",
        mitre_technique_id="T1530",
        mitre_technique_name="Data from Cloud Storage Object",
    ),
    "ssn_like": PatternRule(
        pattern=re.compile(r"\b[0-9]{3}[-.\s]?[0-9]{2}[-.\s]?[0-9]{4}\b"),
        mitre_tactic="Collection (TA0009)",
        mitre_technique_id="T1530",
        mitre_technique_name="Data from Cloud Storage Object",
    ),
    "basic_id_number": PatternRule(
        pattern=re.compile(r"\b(?:id|user_id|employee_id)\s*[:=]\s*['\"]?\d{6,}['\"]?", re.IGNORECASE),
        mitre_tactic="Collection (TA0009)",
        mitre_technique_id="T1530",
        mitre_technique_name="Data from Cloud Storage Object",
    ),
}

DLP_LOG_PREFIX = "[DLP]"


def _log(msg: str) -> None:
    print(f"{DLP_LOG_PREFIX} {msg}", file=sys.stderr, flush=True)


@dataclass
class SensitivityResult:
    """Result of DLP analysis for one bucket's sampled content."""
    has_sensitive_data: bool
    sensitivity_reason: str
    matched_categories: List[str] = field(default_factory=list)
    mitre_tags: List[MitreTag] = field(default_factory=list)


def safe_decode(content: bytes) -> Optional[str]:
    """Decode byte stream to UTF-8 string; return None for likely binary content."""
    if not content:
        return None
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        decoded = content.decode("utf-8", errors="replace")
        if decoded.count("\uFFFD") > min(100, len(decoded) // 5):
            return None
        return decoded
    except Exception:
        return None


def _analyze_with_regex(text: str) -> List[MitreTag]:
    """Run all rules; return MITRE-tagged matches."""
    if not text or not text.strip():
        return []
    tags: List[MitreTag] = []
    for name, rule in DLP_RULES.items():
        if rule.pattern.search(text):
            tags.append(
                MitreTag(
                    pattern_name=name,
                    mitre_tactic=rule.mitre_tactic,
                    mitre_technique_id=rule.mitre_technique_id,
                    mitre_technique_name=rule.mitre_technique_name,
                )
            )
    return tags


def analyze_sensitivity(
    combined_text: str,
    use_genai: bool = True,
    file_samples: Optional[List[Tuple[str, int]]] = None,
    log_detail: bool = True,
) -> SensitivityResult:
    """
    Analyze combined sampled content for sensitivity with MITRE-mapped tags.

    - file_samples: optional list of (key, size_bytes) for logging.
    - log_detail: if True, logs analyzed files and MITRE IDs for triggered rules.
    """
    if file_samples and log_detail:
        for key, size in file_samples:
            _log(f"Analyzed file: {key} ({size} bytes)")

    if not combined_text.strip() and file_samples and log_detail:
        _log("WARNING: No text content received from sampled files (decode may have failed).")

    tags = _analyze_with_regex(combined_text)
    if tags:
        matched_names = [t.pattern_name for t in tags]
        reason = "Matched patterns: " + ", ".join(matched_names)
        if log_detail:
            for t in tags:
                _log(
                    "ALERT: pattern '{p}' -> {tid} ({tname}) / {tactic} (value redacted)".format(
                        p=t.pattern_name,
                        tid=t.mitre_technique_id,
                        tname=t.mitre_technique_name,
                        tactic=t.mitre_tactic,
                    )
                )
        return SensitivityResult(
            has_sensitive_data=True,
            sensitivity_reason=reason,
            matched_categories=matched_names,
            mitre_tags=tags,
        )

    if use_genai and combined_text.strip():
        genai_result = _classify_with_genai(combined_text)
        if genai_result is not None:
            if log_detail and genai_result.has_sensitive_data:
                _log("ALERT: GenAI classified content as SENSITIVE")
            return genai_result

    if log_detail and (file_samples or combined_text.strip()):
        _log("No sensitive data detected in sampled content.")
    return SensitivityResult(
        has_sensitive_data=False,
        sensitivity_reason="No sensitive data detected in sampled content.",
        matched_categories=[],
        mitre_tags=[],
    )


def _classify_with_genai(text_sample: str, max_chars: int = 4000) -> Optional[SensitivityResult]:
    """Optional: use GenAI to classify text as Sensitive or Not Sensitive."""
    from ..config import get_gemini_key

    key = get_gemini_key()
    if not key:
        return None
    sample = text_sample[:max_chars] if len(text_sample) > max_chars else text_sample
    try:
        from google import genai

        client = genai.Client(api_key=key)
        resp = client.models.generate_content(
            model="gemini-flash-latest",
            contents=[
                "You are a data classification assistant. Classify the following text sample as SENSITIVE or NOT_SENSITIVE. "
                "SENSITIVE if it contains: credentials, API keys, passwords, private keys, PII (emails, phones, SSN, IDs), "
                "financial data, or confidential organizational data. Reply with exactly one line: SENSITIVE: <short reason> or NOT_SENSITIVE: <short reason>.",
                sample,
            ],
        )
        line = (resp.text or "").strip().split("\n")[0].upper()
        if "SENSITIVE:" in line:
            reason = line.split("SENSITIVE:", 1)[-1].strip() or "GenAI classified as sensitive"
            return SensitivityResult(
                has_sensitive_data=True,
                sensitivity_reason=reason,
                matched_categories=["genai"],
                mitre_tags=[],
            )
        if "NOT_SENSITIVE:" in line:
            reason = line.split("NOT_SENSITIVE:", 1)[-1].strip() or "GenAI: no sensitive data"
            return SensitivityResult(
                has_sensitive_data=False,
                sensitivity_reason=reason,
                matched_categories=[],
                mitre_tags=[],
            )
    except Exception:
        pass
    return None
