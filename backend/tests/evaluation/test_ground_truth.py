"""Unit tests for evaluation.ground_truth.register.

Runs without MongoDB or Terraform — AWS provisioning is not exercised.
All DB interactions are mocked.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from evaluation.ground_truth.models import (
    BucketVariant,
    ExpectedState,
    FakeOrg,
    GroundTruthBucket,
)
from evaluation.ground_truth.register import (
    build_non_existent_entries,
    parse_terraform_output,
    upsert_buckets,
    upsert_orgs,
)


@pytest.fixture
def sample_tf_output() -> dict:
    return {
        "orgs": {
            "value": [
                {"name": "acme-corp", "display_name": "Acme", "domain": "acme-corp.eval", "region": "us-east-1"},
                {"name": "globex-inc", "display_name": "Globex", "domain": "globex-inc.eval", "region": "us-east-1"},
            ]
        },
        "buckets": {
            "value": [
                {
                    "bucket_name": "acme-corp-ab12",
                    "org": "acme-corp",
                    "domain": "acme-corp.eval",
                    "variant": "public_open",
                    "expected_state": "EXPOSED",
                    "region": "us-east-1",
                    "tags": {"Variant": "public_open"},
                },
                {
                    "bucket_name": "acme-corp-ab12-backup-2023",
                    "org": "acme-corp",
                    "domain": "acme-corp.eval",
                    "variant": "medium",
                    "expected_state": "FORBIDDEN",
                    "region": "us-east-1",
                    "tags": {"Variant": "medium"},
                },
                {
                    "bucket_name": "globex-inc-cd34-prod-db",
                    "org": "globex-inc",
                    "domain": "globex-inc.eval",
                    "variant": "medium",
                    "expected_state": "FORBIDDEN",
                    "region": "us-east-1",
                    "tags": {"Variant": "medium"},
                },
            ]
        },
    }


def test_parse_terraform_output_shapes(sample_tf_output: dict) -> None:
    orgs, buckets = parse_terraform_output(sample_tf_output)

    assert len(orgs) == 2
    assert {o.name for o in orgs} == {"acme-corp", "globex-inc"}
    assert all(isinstance(o, FakeOrg) for o in orgs)

    assert len(buckets) == 3
    assert all(isinstance(b, GroundTruthBucket) for b in buckets)
    assert all(b.provisioned for b in buckets)
    # medium-difficulty variant round-trips correctly
    medium = [b for b in buckets if b.variant == BucketVariant.MEDIUM]
    assert len(medium) == 2
    assert any(b.bucket_name.endswith("-backup-2023") for b in medium)
    assert any(b.bucket_name.endswith("-prod-db") for b in medium)


def test_parse_terraform_output_empty() -> None:
    orgs, buckets = parse_terraform_output({})
    assert orgs == []
    assert buckets == []


def test_build_non_existent_is_deterministic() -> None:
    orgs = [FakeOrg(name="acme-corp", display_name="Acme", domain="acme-corp.eval")]
    first = build_non_existent_entries(orgs, per_org=3)
    second = build_non_existent_entries(orgs, per_org=3)

    assert len(first) == 3
    assert [b.bucket_name for b in first] == [b.bucket_name for b in second]
    assert all(b.variant == BucketVariant.NON_EXISTENT for b in first)
    assert all(b.expected_state == ExpectedState.NOT_FOUND for b in first)
    assert all(not b.provisioned for b in first)
    # names must be unique
    assert len({b.bucket_name for b in first}) == 3


def test_build_non_existent_scales_with_orgs() -> None:
    orgs = [
        FakeOrg(name=f"org-{i}", display_name=f"Org{i}", domain=f"org-{i}.eval")
        for i in range(4)
    ]
    entries = build_non_existent_entries(orgs, per_org=2)
    assert len(entries) == 8
    assert len({b.bucket_name for b in entries}) == 8


@pytest.mark.asyncio
async def test_upsert_buckets_calls_update_one_per_bucket() -> None:
    db = MagicMock()
    coll = MagicMock()
    coll.update_one = AsyncMock()
    db.__getitem__.return_value = coll

    orgs = [FakeOrg(name="acme-corp", display_name="Acme", domain="acme-corp.eval")]
    entries = build_non_existent_entries(orgs, per_org=3)
    count = await upsert_buckets(db, entries)

    assert count == 3
    assert coll.update_one.await_count == 3
    # upsert=True must be passed so re-runs are idempotent
    for call in coll.update_one.await_args_list:
        assert call.kwargs.get("upsert") is True


@pytest.mark.asyncio
async def test_upsert_orgs_idempotent_signature() -> None:
    db = MagicMock()
    coll = MagicMock()
    coll.update_one = AsyncMock()
    db.__getitem__.return_value = coll

    orgs = [
        FakeOrg(name="acme-corp", display_name="Acme", domain="acme-corp.eval"),
        FakeOrg(name="globex-inc", display_name="Globex", domain="globex-inc.eval"),
    ]
    count = await upsert_orgs(db, orgs)
    assert count == 2
    assert coll.update_one.await_count == 2


def test_ground_truth_bucket_serializes_for_mongo() -> None:
    b = GroundTruthBucket(
        bucket_name="acme-corp-ab12-backup-2023",
        org="acme-corp",
        domain="acme-corp.eval",
        variant=BucketVariant.MEDIUM,
        expected_state=ExpectedState.FORBIDDEN,
    )
    doc = b.to_mongo()
    assert doc["bucket_name"] == "acme-corp-ab12-backup-2023"
    assert doc["variant"] in (BucketVariant.MEDIUM, "medium")  # enum or str value acceptable
    assert doc["expected_state"] in (ExpectedState.FORBIDDEN, "FORBIDDEN")
    assert doc["provisioned"] is True
