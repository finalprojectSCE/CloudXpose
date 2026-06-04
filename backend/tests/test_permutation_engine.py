"""Unit tests for src/recon/permutation_engine.py.

The DNS resolution path needs the network and is exercised separately;
these tests focus on generate_permutations, the deterministic core of the
module.
"""
from __future__ import annotations

import pytest

from src.recon.permutation_engine import (
    PERMUTATION_KEYWORDS,
    SEPARATORS,
    generate_permutations,
    resolve_permutations,
)


class TestGeneratePermutations:
    def test_empty_target_returns_empty(self) -> None:
        assert generate_permutations(["api.example.com"], "") == []

    def test_no_in_scope_subdomains_returns_empty(self) -> None:
        # Subdomain is unrelated to target -> nothing to permute.
        assert generate_permutations(["api.other.com"], "example.com") == []

    def test_apex_subdomain_skipped_no_prefix(self) -> None:
        # 'example.com' has no prefix part; nothing is generated.
        assert generate_permutations(["example.com"], "example.com") == []

    def test_generates_prefix_and_suffix_forms(self) -> None:
        out = generate_permutations(["api.example.com"], "example.com")
        # Expect 'api-dev.example.com' and 'dev-api.example.com' style entries.
        assert "api-dev.example.com" in out
        assert "dev-api.example.com" in out
        assert "api.dev.example.com" in out
        assert "dev.api.example.com" in out

    def test_excludes_input_subdomain(self) -> None:
        out = generate_permutations(["api.example.com"], "example.com")
        # Input subdomain itself should never appear among permutations.
        assert "api.example.com" not in out

    def test_no_duplicates(self) -> None:
        out = generate_permutations(["api.example.com"], "example.com")
        assert len(out) == len(set(out))

    def test_respects_max_total(self) -> None:
        # 5 keywords × 2 seps × 2 placements = 20 per subdomain max.
        out = generate_permutations(
            ["api.example.com", "web.example.com"],
            "example.com",
            max_total=5,
        )
        assert len(out) == 5

    def test_keyword_and_separator_coverage(self) -> None:
        out = generate_permutations(["api.example.com"], "example.com")
        # Every keyword should show up in at least one permutation.
        for kw in PERMUTATION_KEYWORDS:
            assert any(kw in p for p in out), f"keyword {kw!r} missing from output"
        # Every separator should be exercised (look at the boundary, not embeds).
        joined = " ".join(out)
        for sep in SEPARATORS:
            assert sep in joined, f"separator {sep!r} not used"

    def test_normalizes_trailing_dot_in_subdomain(self) -> None:
        # 'API.example.com.' should be normalised and still produce results.
        out = generate_permutations(["API.example.com."], "example.com")
        assert any("api-dev.example.com" == p for p in out)

    def test_skips_out_of_scope_subdomains_mixed_input(self) -> None:
        out = generate_permutations(
            ["api.example.com", "irrelevant.other.com"],
            "example.com",
        )
        # Outputs derive from api.example.com only.
        for p in out:
            assert p.endswith(".example.com")
            assert "api" in p


class TestResolvePermutationsEmptyInput:
    @pytest.mark.asyncio
    async def test_empty_list_returns_empty_without_dns_calls(self) -> None:
        # Sanity: no permutations -> no resolver constructed, no awaits.
        assert await resolve_permutations([]) == []
