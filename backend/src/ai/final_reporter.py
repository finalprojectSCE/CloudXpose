"""AI reporting stage: management summary + AWS remediation CLI."""
from __future__ import annotations

from typing import Dict, List, Tuple

from .gemini_service import GeminiClient


def _fallback_report(findings: List[Dict]) -> Tuple[str, str]:
    exposed = [f for f in findings if f.get("is_exposed")]
    sensitive = [f for f in findings if f.get("has_sensitive_data")]

    summary = (
        f"Scan completed with {len(findings)} bucket findings. "
        f"Exposed buckets: {len(exposed)}. Sensitive data flags: {len(sensitive)}."
    )
    remediation = (
        "# Block public access and enforce private ACL/policy\n"
        "aws s3api put-public-access-block --bucket <bucket> "
        "--public-access-block-configuration "
        "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true\n"
        "aws s3api put-bucket-acl --bucket <bucket> --acl private"
    )
    return summary, remediation


def generate_management_report(findings: List[Dict]) -> Tuple[str, str, str]:
    """
    Trigger AI only at the final stage. Returns (summary, remediation_cli, source).
    """
    if not findings:
        return (
            "No findings were provided to reporting stage.",
            "aws s3 ls",
            "fallback",
        )

    prompt = (
        "You are a cloud security reporting assistant.\n"
        "Input: verified findings from an S3 exposure pipeline.\n"
        "Output two sections only:\n"
        "1) Management summary (max 6 bullet points)\n"
        "2) AWS CLI remediation commands (concrete, executable)\n"
        f"Findings JSON:\n{findings}"
    )
    try:
        client = GeminiClient()
        lines = client.generate(prompt=prompt, max_items=60)
        text = "\n".join(lines).strip()
        if not text:
            raise RuntimeError("empty model response")

        # Keep extraction simple and robust.
        if "AWS CLI" in text:
            head, tail = text.split("AWS CLI", 1)
            summary = head.strip()
            remediation = "AWS CLI" + tail
        else:
            summary = text
            remediation = "aws s3api put-public-access-block --bucket <bucket> --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
        return summary, remediation, "ai"
    except Exception:
        summary, remediation = _fallback_report(findings)
        return summary, remediation, "fallback"

