"""Register provisioned ground-truth buckets into MongoDB.

Flow:
  1. Run ``terraform output -json`` to get the provisioned bucket list.
  2. Augment with synthetic ``NON_EXISTENT`` entries (not provisioned; used for TN/FP).
  3. Upsert into ``ground_truth_buckets`` with authoritative expected state.

Usage:
    python -m evaluation.ground_truth.register \\
        --tf-dir evaluation/ground_truth/terraform \\
        --non-existent-per-org 3
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Tuple

from motor.motor_asyncio import AsyncIOMotorDatabase

from src.database import get_db

from .models import (
    BucketVariant,
    ExpectedState,
    FakeOrg,
    GroundTruthBucket,
)

logger = logging.getLogger(__name__)

COLL_BUCKETS = "ground_truth_buckets"
COLL_ORGS = "ground_truth_orgs"


# ── Terraform interop ─────────────────────────────────────────────────────────

def run_terraform_output(tf_dir: Path) -> Dict[str, Any]:
    """Invoke ``terraform output -json`` and parse the result.

    Raises FileNotFoundError if ``terraform`` is not on PATH or the state file
    is missing — callers should treat this as "nothing to register yet".
    """
    if not tf_dir.is_dir():
        raise FileNotFoundError(f"Terraform directory not found: {tf_dir}")

    result = subprocess.run(
        ["terraform", "output", "-json"],
        cwd=str(tf_dir),
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def parse_terraform_output(tf_output: Dict[str, Any]) -> Tuple[List[FakeOrg], List[GroundTruthBucket]]:
    """Transform ``terraform output -json`` structure into typed models.

    Expected TF output shape (defined in terraform/outputs.tf):
        {
          "orgs": {"value": [{"name":..., "domain":..., "region":...}, ...]},
          "buckets": {"value": [
              {"bucket_name":..., "org":..., "variant":..., "expected_state":..., "region":...},
              ...
          ]}
        }
    """
    orgs_raw = tf_output.get("orgs", {}).get("value", []) or []
    buckets_raw = tf_output.get("buckets", {}).get("value", []) or []

    orgs: List[FakeOrg] = []
    for o in orgs_raw:
        orgs.append(FakeOrg(
            name=o["name"],
            display_name=o.get("display_name", o["name"]),
            domain=o["domain"],
            region=o.get("region", "us-east-1"),
            behind_cloudflare=bool(o.get("behind_cloudflare", False)),
        ))

    buckets: List[GroundTruthBucket] = []
    for b in buckets_raw:
        variant = BucketVariant(b["variant"])
        expected = ExpectedState(b["expected_state"])
        buckets.append(GroundTruthBucket(
            bucket_name=b["bucket_name"],
            org=b["org"],
            domain=b["domain"],
            variant=variant,
            expected_state=expected,
            aws_region=b.get("region", "us-east-1"),
            belongs_to_org=True,
            provisioned=True,
            tags=b.get("tags", {}) or {},
            notes=b.get("notes"),
        ))
    return orgs, buckets


# ── Synthetic negatives ───────────────────────────────────────────────────────

def build_non_existent_entries(orgs: List[FakeOrg], per_org: int = 3) -> List[GroundTruthBucket]:
    """Generate deterministic fake bucket names that should never resolve.

    Names use a SHA256-derived random-looking suffix so they're both
    (a) stable across runs, and (b) extremely unlikely to collide with real buckets.
    """
    out: List[GroundTruthBucket] = []
    for org in orgs:
        for idx in range(per_org):
            seed = f"nonexistent::{org.name}::{idx}"
            suffix = hashlib.sha256(seed.encode()).hexdigest()[:12]
            name = f"{org.name}-ghost-{suffix}"
            out.append(GroundTruthBucket(
                bucket_name=name,
                org=org.name,
                domain=org.domain,
                variant=BucketVariant.NON_EXISTENT,
                expected_state=ExpectedState.NOT_FOUND,
                aws_region=org.region,
                belongs_to_org=True,
                provisioned=False,
                tags={},
                notes="synthetic non-existent entry (never provisioned)",
            ))
    return out


# ── Mongo upsert ──────────────────────────────────────────────────────────────

async def upsert_orgs(db: AsyncIOMotorDatabase, orgs: List[FakeOrg]) -> int:
    if not orgs:
        return 0
    count = 0
    for org in orgs:
        await db[COLL_ORGS].update_one(
            {"name": org.name},
            {"$set": org.model_dump(mode="python")},
            upsert=True,
        )
        count += 1
    return count


async def upsert_buckets(db: AsyncIOMotorDatabase, buckets: List[GroundTruthBucket]) -> int:
    if not buckets:
        return 0
    count = 0
    for b in buckets:
        await db[COLL_BUCKETS].update_one(
            {"bucket_name": b.bucket_name},
            {"$set": b.to_mongo()},
            upsert=True,
        )
        count += 1
    return count


async def ensure_indexes(db: AsyncIOMotorDatabase) -> None:
    await db[COLL_BUCKETS].create_index("bucket_name", unique=True)
    await db[COLL_BUCKETS].create_index([("org", 1), ("variant", 1)])
    await db[COLL_BUCKETS].create_index("expected_state")
    await db[COLL_ORGS].create_index("name", unique=True)


# ── Top-level entry ───────────────────────────────────────────────────────────

async def register_from_terraform(
    tf_dir: Path,
    non_existent_per_org: int = 3,
    db: AsyncIOMotorDatabase | None = None,
) -> Dict[str, int]:
    """Read TF output, build ground truth, and upsert into Mongo.

    Returns a count dict: ``{"orgs": N, "provisioned": N, "non_existent": N}``.
    """
    db = db if db is not None else get_db()
    await ensure_indexes(db)

    tf_output = run_terraform_output(tf_dir)
    orgs, provisioned = parse_terraform_output(tf_output)
    non_existent = build_non_existent_entries(orgs, per_org=non_existent_per_org)

    orgs_count = await upsert_orgs(db, orgs)
    prov_count = await upsert_buckets(db, provisioned)
    ne_count = await upsert_buckets(db, non_existent)

    return {
        "orgs": orgs_count,
        "provisioned": prov_count,
        "non_existent": ne_count,
        "total_buckets": prov_count + ne_count,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Register ground-truth buckets into MongoDB.")
    parser.add_argument(
        "--tf-dir",
        type=Path,
        default=Path(__file__).parent / "terraform",
        help="Path to the terraform/ directory holding the state file.",
    )
    parser.add_argument(
        "--non-existent-per-org",
        type=int,
        default=3,
        help="How many synthetic non-existent entries to add per org.",
    )
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
    counts = asyncio.run(register_from_terraform(args.tf_dir, args.non_existent_per_org))
    print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    main()
