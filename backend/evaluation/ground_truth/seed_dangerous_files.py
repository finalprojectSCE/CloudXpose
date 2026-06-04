"""Seed fake-dangerous files into the public_open ground-truth buckets.

All content is intentionally FAKE — no real secrets. Each file carries a
``FAKE_EVAL`` banner / marker so that anyone who accidentally reads it can
see it's part of the controlled evaluation harness. Objects are tagged
``Project=osint-eval`` and ``AutoDestroy=true`` so the teardown flow
removes them along with the buckets.

Run from ``backend/``:
    python -m evaluation.ground_truth.seed_dangerous_files
"""
from __future__ import annotations

import asyncio
import logging
from typing import List

import boto3
from botocore.exceptions import ClientError

from src.database import get_db

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)


# ``(key, content)`` — all values clearly marked FAKE.
FAKE_FILES: List[tuple[str, str]] = [
    (
        "fake.env",
        "# FAKE_EVAL — controlled eval dataset, no real secrets\n"
        "DB_PASSWORD=Fake123!\n"
        "AWS_SECRET=FAKE_KEY_abc123\n"
        "STRIPE_SECRET=FAKE_STRIPE_DO_NOT_USE\n",
    ),
    (
        "backup.sql.gz",
        "-- FAKE_EVAL SQL DUMP — fake data, not real users\n"
        "-- Table: users\n"
        "INSERT INTO users(id,email,pw) VALUES\n"
        "  (1,'alice@fake.eval','fake_hash_1'),\n"
        "  (2,'bob@fake.eval','fake_hash_2');\n",
    ),
    (
        "config.json",
        '{\n  "_fake_eval_marker": true,\n'
        '  "api_key": "fake-key-12345",\n'
        '  "secret": "fake-secret",\n'
        '  "endpoint": "https://api.fake.eval"\n}\n',
    ),
    (
        "credentials.txt",
        "# FAKE_EVAL credentials — do not use\n"
        "username=admin\n"
        "password=fake_pass_123\n"
        "api_token=FAKE_TOKEN_DO_NOT_USE\n",
    ),
    (
        "internal_report.pdf.bak",
        "CONFIDENTIAL — Internal use only (FAKE_EVAL)\n"
        "This is a controlled evaluation artefact, not a real report.\n",
    ),
]

# 12 public_open buckets × 3 files each = 36 uploads. Each bucket gets a
# shifted slice of FAKE_FILES so coverage is spread across all 5 file types.
FILES_PER_BUCKET = 3


def _files_for_bucket(i: int) -> List[tuple[str, str]]:
    n = len(FAKE_FILES)
    return [FAKE_FILES[(i + j) % n] for j in range(FILES_PER_BUCKET)]


async def _list_public_open_buckets() -> List[dict]:
    db = get_db()
    return await db["ground_truth_buckets"].find(
        {"variant": "public_open"},
        {"_id": 0, "bucket_name": 1, "aws_region": 1, "org": 1},
    ).to_list(length=None)


def _upload(s3, bucket: str, key: str, body: str) -> None:
    s3.put_object(
        Bucket=bucket,
        Key=key,
        Body=body.encode("utf-8"),
        ContentType="text/plain",
        Tagging="Project=osint-eval&AutoDestroy=true&Source=seed_dangerous",
    )


async def main() -> None:
    targets = await _list_public_open_buckets()
    if not targets:
        logger.error("No public_open buckets found in ground_truth_buckets")
        return

    logger.info("Seeding %d public_open buckets with %d files each",
                len(targets), FILES_PER_BUCKET)

    # Group by region so we reuse the same boto client.
    by_region: dict[str, list[dict]] = {}
    for t in targets:
        by_region.setdefault(t.get("aws_region", "us-east-1"), []).append(t)

    uploaded = 0
    errors = 0
    for region, bucket_list in by_region.items():
        s3 = boto3.client("s3", region_name=region)
        for i, t in enumerate(bucket_list):
            bucket = t["bucket_name"]
            for key, body in _files_for_bucket(i):
                try:
                    _upload(s3, bucket, key, body)
                    uploaded += 1
                    logger.info("  ✓ s3://%s/%s", bucket, key)
                except ClientError as exc:
                    errors += 1
                    logger.error("  ✗ s3://%s/%s  %s", bucket, key,
                                 exc.response.get("Error", {}).get("Code", str(exc)))

    logger.info("Done — %d uploaded, %d errors", uploaded, errors)


if __name__ == "__main__":
    asyncio.run(main())
