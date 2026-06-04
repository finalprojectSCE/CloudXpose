"""Input validation helpers for scan targets and safe DB string inputs.

Single source of truth for accepting user-supplied domain and bucket
inputs.  Used by Pydantic request models as well as the WebSocket / SSE
handlers that parse raw JSON payloads.

Reject policy
-------------
* Non-string types (e.g. ``{"$ne": None}`` from a malicious client) — this
  is the core defence against NoSQL operator injection, because every
  user input is forced through ``ensure_plain_str`` before it can reach
  a Mongo filter, an HTTP URL, or a CLI argument.
* Strings containing whitespace, control characters, or characters that
  are syntactically never valid in a domain / bucket name (``$``, ``{``,
  ``}``, ``;``, backticks, quotes, pipes, etc.).
* Values longer than the AWS / RFC 1035 maximums.

Accept policy
-------------
* Fully-qualified domain names matching RFC 1035 label rules
  (1-63 chars per label, ``a-z 0-9 -``; 2+ labels; TLD ≥ 2 chars).
* Syntactically valid AWS S3 bucket names (3-63 chars, lowercase,
  ``a-z / 0-9 / . / -``; no leading/trailing dot/dash, no adjacent
  dots, not formatted like an IP address).
"""
from __future__ import annotations

import re
from typing import List, Tuple


# RFC 1035 inspired FQDN regex — at least two labels, TLD ≥ 2 alpha.
# Accepts punycode (``xn--``) labels but rejects leading/trailing hyphens.
_FQDN_LABEL = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)"
_FQDN_RE = re.compile(
    rf"^{_FQDN_LABEL}(?:\.{_FQDN_LABEL})*\.[a-z]{{2,63}}$",
    re.IGNORECASE,
)

# Conservative AWS S3 naming rules (DNS-compliant buckets only).
_BUCKET_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.\-]{1,61}[a-z0-9])$")
_BUCKET_IP_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")

MAX_FQDN_LENGTH = 253
MAX_BUCKET_LENGTH = 63
MAX_CANDIDATES = 500

# Characters that must never appear in a target string.  Their presence
# almost certainly indicates an injection attempt or a malformed paste.
_DENY_CHARS = frozenset("${}[]<>|\\\"'`;*&!()\t\n\r ")

# Sentinel used by the frontend's direct-bucket flow (``/scan/probe-buckets``)
# to signal "no domain context — just probe these buckets".
DIRECT_BUCKET_SENTINEL = "direct-bucket-scan"


class TargetValidationError(ValueError):
    """Raised when a user-supplied target fails validation."""


def _reject_non_string(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise TargetValidationError(
            f"{field} must be a string; received {type(value).__name__}."
        )
    return value


def ensure_plain_str(value: object, field: str = "value") -> str:
    """Cast safely to ``str`` and reject obvious NoSQL-injection shapes.

    Prevents payloads like ``{"$ne": null}`` or ``{"$where": "..."}``
    from ever reaching a Mongo filter by refusing anything that isn't a
    plain string up-front.  This is *type-only* validation; downstream
    callers that need stricter character rules (e.g. identifiers) should
    layer on :func:`ensure_identifier_str` or a specific validator.
    """
    s = _reject_non_string(value, field).strip()
    if not s:
        raise TargetValidationError(f"{field} cannot be empty.")
    return s


def ensure_identifier_str(value: object, field: str = "value") -> str:
    """Stricter form of :func:`ensure_plain_str` that rejects shell / NoSQL
    meta-characters.  Use for fields that are supposed to look like
    identifiers (domains, bucket names, collection names, etc.)."""
    s = ensure_plain_str(value, field)
    if any(ch in _DENY_CHARS for ch in s):
        raise TargetValidationError(f"{field} contains forbidden characters.")
    return s


def _strip_scheme_and_path(s: str) -> str:
    """Peel off protocol, path, port, and userinfo from a pasted URL."""
    if s.startswith("http://"):
        s = s[7:]
    elif s.startswith("https://"):
        s = s[8:]
    s = s.split("/", 1)[0]
    s = s.rsplit("@", 1)[-1]
    s = s.split(":", 1)[0]
    return s


def validate_fqdn(value: object) -> str:
    """Return a normalised, lower-case FQDN or raise ``TargetValidationError``.

    Raises on any input that fails structural validation — including
    single-letter strings like ``"K"``, single-label hosts like
    ``"localhost"``, or anything with a ``$`` / ``{`` / ``}`` injection
    character.
    """
    s = _reject_non_string(value, "domain").strip().lower()
    s = _strip_scheme_and_path(s)
    if not s:
        raise TargetValidationError("domain cannot be empty.")
    if len(s) > MAX_FQDN_LENGTH:
        raise TargetValidationError(
            f"domain exceeds max length of {MAX_FQDN_LENGTH} characters."
        )
    if any(ch in _DENY_CHARS for ch in s):
        raise TargetValidationError("domain contains forbidden characters.")
    if not _FQDN_RE.match(s):
        raise TargetValidationError(
            "domain is not a valid FQDN (e.g. 'company.com')."
        )
    return s


def validate_bucket_name(value: object) -> str:
    """Return a normalised S3 bucket name or raise ``TargetValidationError``."""
    s = _reject_non_string(value, "bucket name").strip().lower()
    if not s:
        raise TargetValidationError("bucket name cannot be empty.")
    if len(s) < 3 or len(s) > MAX_BUCKET_LENGTH:
        raise TargetValidationError(
            f"bucket name must be 3-{MAX_BUCKET_LENGTH} characters."
        )
    if any(ch in _DENY_CHARS for ch in s):
        raise TargetValidationError("bucket name contains forbidden characters.")
    if ".." in s or ".-" in s or "-." in s:
        raise TargetValidationError("bucket name has invalid adjacent punctuation.")
    if _BUCKET_IP_RE.match(s):
        raise TargetValidationError("bucket name cannot be an IP address.")
    if not _BUCKET_RE.match(s):
        raise TargetValidationError(
            "bucket name must be lowercase letters, digits, '.' or '-' "
            "and start/end with an alphanumeric."
        )
    return s


def validate_target(value: object) -> Tuple[str, str]:
    """Accept either a domain or a single bucket name.

    Returns ``(kind, normalised)`` where ``kind`` is ``"domain"`` or
    ``"bucket"``.  Used by endpoints that accept both input shapes.
    """
    s = _reject_non_string(value, "target").strip()
    if not s:
        raise TargetValidationError("target cannot be empty.")
    try:
        return ("domain", validate_fqdn(s))
    except TargetValidationError:
        pass
    return ("bucket", validate_bucket_name(s))


def validate_bucket_list(values: object) -> List[str]:
    """Validate a list of candidate bucket names, de-duplicated and capped."""
    if not isinstance(values, list):
        raise TargetValidationError("candidates must be a list of strings.")
    if len(values) > MAX_CANDIDATES:
        raise TargetValidationError(
            f"candidates list exceeds max of {MAX_CANDIDATES} entries."
        )
    cleaned: List[str] = []
    seen: set[str] = set()
    for v in values:
        name = validate_bucket_name(v)
        if name not in seen:
            cleaned.append(name)
            seen.add(name)
    return cleaned


def sanitize_mongo_filter(raw: object) -> dict:
    """Return a Mongo filter dict with only string-typed, operator-free fields.

    Rejects any top-level key starting with ``$`` and any non-primitive
    value.  Use whenever a filter is constructed from data that crossed a
    trust boundary (HTTP query string, JSON body, WebSocket payload).
    Constant, developer-authored filters (``{}``, ``{"source": "x"}``)
    do NOT need this function — they have no user input to sanitize.
    """
    if not isinstance(raw, dict):
        raise TargetValidationError("filter must be an object.")
    clean: dict = {}
    for k, v in raw.items():
        if not isinstance(k, str) or k.startswith("$") or "." in k:
            raise TargetValidationError(f"illegal filter key: {k!r}")
        if not isinstance(v, (str, int, float, bool)) and v is not None:
            raise TargetValidationError(
                f"illegal filter value for {k!r} (type {type(v).__name__})."
            )
        clean[k] = v
    return clean
