"""Deterministic OSINT-first S3 candidate generation (no AI guessing)."""
from __future__ import annotations

from itertools import product
from typing import Iterable, List, Set
from .target_scope import extract_base_keyword


COMMON_S3_KEYWORDS = [
    "backup",
    "backups",
    "prod",
    "production",
    "dev",
    "staging",
    "logs",
    "log",
    "public",
    "private",
    "assets",
    "media",
    "static",
    "files",
    "data",
    "archive",
    "exports",
    "uploads",
    "downloads",
    "tmp",
]

DEFAULT_AWS_REGIONS = [
    "us-east-1",
    "us-west-2",
    "eu-central-1",
    "eu-west-1",
]

DEFAULT_ENVS = ["dev", "staging", "prod"]


def _unique(seq: Iterable[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for item in seq:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def generate_deterministic_s3_candidates(
    domain: str,
    subdomains: List[str],
    discovered_bucket_hosts: List[str] | None = None,
    max_items: int = 120,
) -> List[str]:
    """
    Generate S3 candidates from deterministic wordlists + default AWS naming patterns.
    """
    discovered_bucket_hosts = discovered_bucket_hosts or []
    domain = (domain or "").strip().lower()
    keyword = extract_base_keyword(domain)
    if not keyword:
        return []
    anchor_token = keyword

    candidates: List[str] = []

    candidates.append(domain)
    candidates.append(domain.replace(".", "-"))
    first_label = domain.split(".")[0]
    if first_label and first_label != domain:
        candidates.append(first_label)

    for sub in subdomains or []:
        s = (sub or "").strip().lower()
        if not s or anchor_token not in s:
            continue
        candidates.append(s)
        candidates.append(s.replace(".", "-"))

    # A) Strict required permutations only:
    # [domain]-[word], [domain].[word], [word]-[domain], [word].[domain]
    for kw in COMMON_S3_KEYWORDS:
        candidates.append(f"{anchor_token}-{kw}")
        candidates.append(f"{anchor_token}.{kw}")
        candidates.append(f"{kw}-{anchor_token}")
        candidates.append(f"{kw}.{anchor_token}")

    # B) Add env variants
    for env, kw in product(DEFAULT_ENVS, COMMON_S3_KEYWORDS):
        candidates.append(f"{anchor_token}-{env}-{kw}")
        candidates.append(f"{anchor_token}-{kw}-{env}")
        candidates.append(f"{env}-{anchor_token}-{kw}")  # still includes keyword

    # C) AWS default naming-style patterns
    for env in DEFAULT_ENVS:
        candidates.append(f"amplify-{anchor_token}-{env}")
    for region in DEFAULT_AWS_REGIONS:
        # account-id is unknown in passive mode; deterministic approximation
        candidates.append(f"elasticbeanstalk-{region}-{anchor_token}")

    # D) Add bucket names discovered from JS scraping
    for host in discovered_bucket_hosts:
        h = host.strip().lower()
        if not h:
            continue
        candidate = h.split(".s3.amazonaws.com")[0] if ".s3.amazonaws.com" in h else h
        # Keep strict domain lineage: only keep JS-extracted buckets containing
        # domain root or full domain slug.
        if anchor_token in candidate:
            candidates.append(candidate)

    candidates = _unique(candidates)
    return candidates[:max_items]

