"""Adapter for *our* S3 probe, so it shows up alongside baselines on the same chart.

This wraps :mod:`src.scan.bucket_prober` with the unified output schema.
"""

from __future__ import annotations

from typing import List

from .base import BaselineAdapter, BaselineFinding, ToolStatus


class OursAdapter(BaselineAdapter):
    tool_name = "ours"
    binary_name = None  # pure-Python; always available

    async def _run(self, target: str, candidates: List[str]) -> List[BaselineFinding]:
        from src.scan.bucket_prober import probe_buckets_async

        results = await probe_buckets_async(bucket_names=candidates, max_concurrent=20)
        out: List[BaselineFinding] = []
        for pr in results:
            if pr.exposed:
                status = ToolStatus.EXPOSED
            elif pr.http_status in (403,):
                status = ToolStatus.FORBIDDEN
            elif pr.http_status == 404:
                status = ToolStatus.NOT_FOUND
            else:
                status = ToolStatus.UNKNOWN
            out.append(BaselineFinding(
                bucket_name=pr.name,
                status=status,
                found_by=self.tool_name,
                http_status=pr.http_status,
                extra={"aws_region": pr.aws_region, "list_error": pr.list_error},
            ))
        return out
