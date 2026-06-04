"""Destroy all provisioned ground-truth resources and verify cleanup.

Two safety layers:
  1. ``terraform destroy`` removes everything TF knows about.
  2. A post-check scans S3 for any bucket still tagged ``Project=osint-eval``
     and reports stragglers (human must investigate before re-running).

Usage:
    python -m evaluation.ground_truth.teardown \\
        --tf-dir evaluation/ground_truth/terraform \\
        --yes
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

from src.database import get_db

from .register import COLL_BUCKETS, COLL_ORGS

logger = logging.getLogger(__name__)

REQUIRED_TAG_KEY = "Project"
REQUIRED_TAG_VALUE = "osint-eval"


def run_terraform_destroy(tf_dir: Path, auto_approve: bool) -> int:
    """Run ``terraform destroy`` and return its exit code."""
    cmd = ["terraform", "destroy"]
    if auto_approve:
        cmd.append("-auto-approve")
    logger.info("Running %s in %s", " ".join(cmd), tf_dir)
    result = subprocess.run(cmd, cwd=str(tf_dir))
    return result.returncode


def find_stragglers(region: str = "us-east-1") -> List[str]:
    """Scan S3 for buckets still tagged ``Project=osint-eval`` after destroy.

    Requires ``boto3`` and working AWS credentials. Returns bucket names that
    still exist — an empty list means a clean teardown.
    """
    try:
        import boto3  # type: ignore
        from botocore.exceptions import ClientError  # type: ignore
    except ImportError:
        logger.warning("boto3 not installed — skipping straggler check.")
        return []

    s3 = boto3.client("s3", region_name=region)
    stragglers: List[str] = []
    try:
        resp = s3.list_buckets()
    except Exception as exc:  # noqa: BLE001
        logger.error("Could not list S3 buckets: %s", exc)
        return []

    for b in resp.get("Buckets", []):
        name = b["Name"]
        try:
            tags = s3.get_bucket_tagging(Bucket=name).get("TagSet", [])
        except ClientError:
            continue
        for t in tags:
            if t.get("Key") == REQUIRED_TAG_KEY and t.get("Value") == REQUIRED_TAG_VALUE:
                stragglers.append(name)
                break
    return stragglers


async def drop_ground_truth_collections(confirm: bool = False) -> Optional[dict]:
    """Delete the Mongo collections that track the ground truth.

    Only runs when ``confirm`` is True — otherwise returns None for a dry-run.
    """
    if not confirm:
        return None
    db = get_db()
    buckets_deleted = (await db[COLL_BUCKETS].delete_many({})).deleted_count
    orgs_deleted = (await db[COLL_ORGS].delete_many({})).deleted_count
    return {"buckets_deleted": buckets_deleted, "orgs_deleted": orgs_deleted}


def main() -> None:
    parser = argparse.ArgumentParser(description="Destroy ground-truth resources.")
    parser.add_argument("--tf-dir", type=Path, default=Path(__file__).parent / "terraform")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--yes", action="store_true", help="Auto-approve terraform destroy.")
    parser.add_argument(
        "--purge-mongo",
        action="store_true",
        help="Also delete the Mongo ground-truth collections.",
    )
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)

    rc = run_terraform_destroy(args.tf_dir, auto_approve=args.yes)
    if rc != 0:
        logger.error("terraform destroy returned non-zero exit code %s", rc)
        sys.exit(rc)

    stragglers = find_stragglers(region=args.region)
    report = {
        "terraform_destroy_rc": rc,
        "stragglers": stragglers,
        "mongo_purge": None,
    }

    if args.purge_mongo:
        report["mongo_purge"] = asyncio.run(drop_ground_truth_collections(confirm=True))

    print(json.dumps(report, indent=2))
    if stragglers:
        logger.warning("⚠ %d straggler bucket(s) remain — investigate before re-running.", len(stragglers))
        sys.exit(2)


if __name__ == "__main__":
    main()
