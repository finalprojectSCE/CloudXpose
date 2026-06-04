"""Diagnostic: compare fake files in S3 vs what the pipeline saw + flagged.

Run from backend/:
    python -m evaluation.ground_truth.diagnose_dangerous
"""
from __future__ import annotations

import asyncio
import logging
import re
from typing import Dict, List, Tuple

import boto3
from botocore.exceptions import ClientError

from src.database import get_db
from src.routers.evaluation import _DANGEROUS_KEY_RE
from src.scan.bucket_prober import (
    BINARY_EXTENSIONS,
    PRIORITY_EXTENSIONS,
    _has_readable_extension,
)

from .seed_dangerous_files import FAKE_FILES

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger(__name__)

FAKE_KEYS = {k for k, _ in FAKE_FILES}


async def _public_open_buckets() -> List[dict]:
    db = get_db()
    return await db["ground_truth_buckets"].find(
        {"variant": "public_open"},
        {"_id": 0, "bucket_name": 1, "aws_region": 1},
    ).to_list(length=None)


def _list_fake_in_bucket(s3, bucket: str) -> List[str]:
    try:
        resp = s3.list_objects_v2(Bucket=bucket, MaxKeys=200)
    except ClientError as exc:
        logger.warning("  ! list failed for %s: %s", bucket, exc.response.get("Error", {}).get("Code"))
        return []
    keys = [obj["Key"] for obj in resp.get("Contents", [])]
    return [k for k in keys if k in FAKE_KEYS]


async def _sampled_files_per_bucket() -> Dict[str, List[str]]:
    db = get_db()
    scans = await db["probe_scans"].find(
        {"source": "evaluation_populate_all"},
        {"_id": 0, "results": 1},
    ).to_list(length=None)
    out: Dict[str, List[str]] = {}
    for scan in scans:
        for r in scan.get("results") or []:
            name = r.get("name") or ""
            keys = [f.get("key") or "" for f in (r.get("sampled_files") or [])]
            out.setdefault(name, []).extend(keys)
    return out


def _why_missed(key: str, sampled_keys: List[str]) -> Tuple[str, str]:
    """Return (stage, reason) for a key the pipeline did not flag."""
    if key in sampled_keys and _DANGEROUS_KEY_RE.search(key):
        return ("flagged", "—")
    if key in sampled_keys:
        return ("regex", f"sampled but no _DANGEROUS_KEY_RE match")
    if not _has_readable_extension(key):
        kl = key.lower()
        if any(kl.endswith(ext) or kl.endswith(ext + ".gz") for ext in BINARY_EXTENSIONS):
            return ("binary", "filtered: .gz / binary extension")
        return ("non-priority", f"filtered: ext not in PRIORITY_EXTENSIONS {PRIORITY_EXTENSIONS}")
    return ("not-sampled", "readable but not in latest probe_scans (rerun populate_all?)")


async def main() -> None:
    buckets = await _public_open_buckets()
    if not buckets:
        logger.error("No public_open buckets in ground_truth_buckets")
        return

    by_region: Dict[str, list] = {}
    for b in buckets:
        by_region.setdefault(b.get("aws_region", "us-east-1"), []).append(b)

    s3_files: Dict[str, List[str]] = {}
    for region, blist in by_region.items():
        s3 = boto3.client("s3", region_name=region)
        for b in blist:
            s3_files[b["bucket_name"]] = _list_fake_in_bucket(s3, b["bucket_name"])

    sampled = await _sampled_files_per_bucket()

    total_uploaded = 0
    by_filetype: Dict[str, int] = {}
    flagged = 0
    missed_by_reason: Dict[str, int] = {}
    rows: List[Tuple[str, str, str, str, str]] = []

    for bucket, keys in sorted(s3_files.items()):
        sampled_keys = sampled.get(bucket, [])
        for key in keys:
            total_uploaded += 1
            by_filetype[key] = by_filetype.get(key, 0) + 1
            stage, reason = _why_missed(key, sampled_keys)
            if stage == "flagged":
                flagged += 1
            else:
                missed_by_reason[stage] = missed_by_reason.get(stage, 0) + 1
            rows.append((bucket, key, stage, reason,
                         "in_sample" if key in sampled_keys else "not_sampled"))

    print("\n========== Per-bucket inventory ==========")
    print(f"{'BUCKET':40} {'KEY':30} {'STAGE':14} {'IN_SCAN':12} REASON")
    for bucket, key, stage, reason, in_sample in rows:
        print(f"{bucket[:40]:40} {key:30} {stage:14} {in_sample:12} {reason}")

    print("\n========== Totals ==========")
    print(f"Buckets seeded:            {len(s3_files)}")
    print(f"Total fake files in S3:    {total_uploaded}")
    print("By file type:")
    for k in sorted(by_filetype):
        print(f"   {k:30} {by_filetype[k]}")
    print()
    print(f"Pipeline flagged dangerous: {flagged}")
    print(f"Missed: {sum(missed_by_reason.values())}")
    for reason, n in sorted(missed_by_reason.items(), key=lambda x: -x[1]):
        print(f"   {reason:20} {n}")


if __name__ == "__main__":
    asyncio.run(main())
