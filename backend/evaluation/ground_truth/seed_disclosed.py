"""Import the publicly disclosed S3 findings corpus into MongoDB.

The corpus is a curated JSON file under ``data/disclosed_findings.json``
containing HackerOne-disclosed / GitHub-public bucket exposures. Items are
stored read-only in ``ground_truth_disclosed`` and used as a real-world
validation set complementing the provisioned ground truth.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
from pathlib import Path
from typing import List

from motor.motor_asyncio import AsyncIOMotorDatabase

from src.database import get_db

from .models import DisclosedFinding

logger = logging.getLogger(__name__)
COLL_DISCLOSED = "ground_truth_disclosed"
DEFAULT_DATA_PATH = Path(__file__).parent / "data" / "disclosed_findings.json"


def load_disclosed(path: Path) -> List[DisclosedFinding]:
    with path.open("r", encoding="utf-8") as f:
        raw = json.load(f)
    return [DisclosedFinding(**item) for item in raw]


async def seed(db: AsyncIOMotorDatabase, items: List[DisclosedFinding]) -> int:
    if not items:
        return 0
    await db[COLL_DISCLOSED].create_index("bucket_name", unique=True)
    count = 0
    for item in items:
        await db[COLL_DISCLOSED].update_one(
            {"bucket_name": item.bucket_name},
            {"$set": item.model_dump(mode="python")},
            upsert=True,
        )
        count += 1
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed the disclosed-findings corpus.")
    parser.add_argument("--path", type=Path, default=DEFAULT_DATA_PATH)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
    items = load_disclosed(args.path)
    n = asyncio.run(seed(get_db(), items))
    print(json.dumps({"imported": n, "source": str(args.path)}, indent=2))


if __name__ == "__main__":
    main()
