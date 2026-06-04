import logging
from typing import Any, Mapping, Optional

from motor.motor_asyncio import AsyncIOMotorClient

from .config import settings
from .validation import TargetValidationError, sanitize_mongo_filter

logger = logging.getLogger(__name__)

_client: AsyncIOMotorClient | None = None

# Whitelist of collections reachable through this module.  Any other
# name passed in from HTTP layer will be rejected so an attacker can
# never address arbitrary internal collections.
_ALLOWED_COLLECTIONS = frozenset(
    {
        "probe_scans",
        "pipeline_scans",
        "ground_truth_buckets",
        "pipeline_stage_metrics",
        "tool_benchmarks",
        "ai_triage_audits",
        "reliability_reports",
        "evaluation_reports",
    }
)


def get_client() -> AsyncIOMotorClient:
    global _client
    if _client is None:
        uri = settings.mongo_uri
        if not uri:
            raise RuntimeError("MONGO_URI is not set in backend/.env")
        _client = AsyncIOMotorClient(uri)
    return _client


def get_db():
    return get_client()["cloud_security"]


def _assert_collection(name: str) -> str:
    if not isinstance(name, str) or name not in _ALLOWED_COLLECTIONS:
        raise ValueError(f"collection {name!r} is not allowed.")
    return name


async def save_scan_result(collection: str, data: dict) -> str | None:
    try:
        coll = _assert_collection(collection)
        if not isinstance(data, dict):
            raise ValueError("scan document must be a dict.")
        db = get_db()
        result = await db[coll].insert_one(data)
        return str(result.inserted_id)
    except Exception as exc:
        logger.error("Failed to save scan result to %s: %s", collection, exc)
        return None


async def get_scan_results(
    collection: str,
    limit: int = 50,
    filter_query: Optional[Mapping[str, Any]] = None,
) -> list:
    """Read scans from an allow-listed collection.

    ``filter_query`` is optional.  When supplied it is passed through
    :func:`sanitize_mongo_filter` so any attempt to smuggle a Mongo
    operator (e.g. ``{"$where": "..."}``) or a dotted path is rejected
    before the query reaches the driver.
    """
    try:
        coll = _assert_collection(collection)
        if not isinstance(limit, int) or limit < 1 or limit > 1000:
            raise ValueError("limit must be an integer in [1, 1000].")
        safe_filter: dict = {}
        if filter_query:
            try:
                safe_filter = sanitize_mongo_filter(filter_query)
            except TargetValidationError as exc:
                raise ValueError(str(exc)) from exc
        db = get_db()
        cursor = (
            db[coll]
            .find(safe_filter, {"_id": 0})
            .sort("scanned_at", -1)
            .limit(limit)
        )
        return await cursor.to_list(length=limit)
    except Exception as exc:
        logger.error("Failed to read from %s: %s", collection, exc)
        return []
