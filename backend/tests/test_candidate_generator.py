"""Regression tests for src/recon/candidate_generator.py.

Locks in the two fixes documented in docs/REAL_WORLD_VALIDATION.md §6/§7:
  - identity candidates (literal target as bucket name in three forms)
  - the ``subdomains`` argument is consumed and gated on the anchor token
"""
from __future__ import annotations

from src.recon.candidate_generator import generate_deterministic_s3_candidates


def test_identity_candidates_for_flaws_cloud() -> None:
    candidates = generate_deterministic_s3_candidates("flaws.cloud", subdomains=[])
    assert "flaws.cloud" in candidates
    assert "flaws-cloud" in candidates
    assert "flaws" in candidates


def test_subdomain_argument_is_consumed() -> None:
    candidates = generate_deterministic_s3_candidates(
        "flaws.cloud",
        subdomains=["level2-deadbeef.flaws.cloud"],
    )
    assert "level2-deadbeef.flaws.cloud" in candidates
    assert "level2-deadbeef-flaws-cloud" in candidates


def test_out_of_scope_subdomains_are_filtered_out() -> None:
    candidates = generate_deterministic_s3_candidates(
        "flaws.cloud",
        subdomains=["unrelated.example.com", "stranger.org"],
    )
    assert "unrelated.example.com" not in candidates
    assert "unrelated-example-com" not in candidates
    assert "stranger.org" not in candidates


def test_every_candidate_contains_anchor_token() -> None:
    candidates = generate_deterministic_s3_candidates(
        "flaws.cloud",
        subdomains=["www.flaws.cloud"],
    )
    for c in candidates:
        assert "flaws" in c, f"candidate {c!r} leaked past the anchor-token gate"


def test_empty_domain_returns_empty_list() -> None:
    assert generate_deterministic_s3_candidates("", subdomains=[]) == []
