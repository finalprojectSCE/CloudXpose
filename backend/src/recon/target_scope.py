"""Utilities for strict target anchoring and org keyword extraction."""
from __future__ import annotations

from typing import List
from urllib.parse import urlparse
import re


COMMON_SECOND_LEVEL_SUFFIXES = {
    "co",
    "com",
    "net",
    "org",
    "gov",
    "ac",
    "edu",
}


def _sanitize_token(value: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]", "-", (value or "").strip().lower())
    cleaned = re.sub(r"-+", "-", cleaned).strip("-")
    return cleaned


def normalize_target_host(target: str) -> str:
    raw = (target or "").strip().lower()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.hostname or raw).strip().lower().rstrip(".")
    return host


def extract_base_keyword(target: str) -> str:
    """
    Extract the organization/base keyword from domain-like targets.
    Examples:
    - www.google.com -> google
    - google.co.il -> google
    """
    host = normalize_target_host(target)
    if not host:
        return ""
    labels = [x for x in host.split(".") if x]
    if not labels:
        return ""

    if labels[0] in {"www", "m"} and len(labels) > 1:
        labels = labels[1:]

    if len(labels) == 1:
        return _sanitize_token(labels[0])

    suffix_len = 1
    if (
        len(labels) >= 3
        and len(labels[-1]) == 2
        and labels[-2] in COMMON_SECOND_LEVEL_SUFFIXES
    ):
        suffix_len = 2
    base_idx = max(0, len(labels) - (suffix_len + 1))
    return _sanitize_token(labels[base_idx])


def build_target_aliases(target: str) -> List[str]:
    host = normalize_target_host(target)
    base = extract_base_keyword(target)
    aliases = [base]
    if host:
        aliases.append(_sanitize_token(host))
        aliases.append(_sanitize_token(host.replace(".", "-")))
    seen = set()
    out = []
    for item in aliases:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def is_host_in_target_scope(host: str, target_domain: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    t = normalize_target_host(target_domain)
    if not h or not t:
        return False
    return h == t or h.endswith("." + t)

