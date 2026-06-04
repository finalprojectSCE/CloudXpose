"""Validation of the hybrid static + Gemini triage stage.

Two questions this module answers with numbers:
  1. Does the static pre-filter cause us to miss risky buckets?
     → :func:`token_audit.audit_filtered_sample` sends a sampled subset of
     filter-rejected cases to Gemini and counts how many the AI flags.
  2. How well does Gemini's risk classification agree with a human analyst?
     → :func:`kappa.gemini_vs_human_kappa` computes Cohen's Kappa over
     ≥50 jointly-labelled cases.
"""

from .token_audit import (
    AuditResult,
    FilteredCase,
    audit_filtered_sample,
    stratified_sample,
)
from .kappa import gemini_vs_human_kappa, load_human_labels, GeminiLabel

__all__ = [
    "AuditResult",
    "FilteredCase",
    "audit_filtered_sample",
    "stratified_sample",
    "gemini_vs_human_kappa",
    "load_human_labels",
    "GeminiLabel",
]
