"""Regression tests for src/routers/evaluation.py::_DANGEROUS_KEY_RE.

Locks in TECH_DEBT.md Bugs 1 and 4 — the regex must match the five seeded
artifact names that the dangerous-file detector previously missed.
"""
from __future__ import annotations

import pytest

from src.routers.evaluation import _DANGEROUS_KEY_RE


@pytest.mark.parametrize(
    "key",
    [
        "fake.env",
        "config.json",
        "backup.sql.gz",
        "internal_report.pdf.bak",
        "credentials.txt",
    ],
)
def test_dangerous_regex_matches_seeded_artifact(key: str) -> None:
    assert _DANGEROUS_KEY_RE.search(key) is not None, (
        f"_DANGEROUS_KEY_RE failed to match seeded artifact name {key!r}"
    )


@pytest.mark.parametrize(
    "key",
    [
        "welcome.txt",
        "index.html",
        "logo.png",
        "robots.txt",
    ],
)
def test_dangerous_regex_ignores_benign_keys(key: str) -> None:
    assert _DANGEROUS_KEY_RE.search(key) is None, (
        f"_DANGEROUS_KEY_RE flagged benign key {key!r} as dangerous"
    )
