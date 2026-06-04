"""Pydantic models for the ground-truth dataset.

These models define the authoritative schema stored in MongoDB collections:
  - ``ground_truth_buckets``    : provisioned-under-our-AWS-account reference
  - ``ground_truth_disclosed``  : publicly disclosed findings (read-only seed)
  - ``ground_truth_orgs``       : fake-organization metadata
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field


class BucketVariant(str, Enum):
    """Taxonomy of ground-truth bucket variants."""

    PUBLIC_OPEN = "public_open"          # public-read ACL, objects listable + readable
    PUBLIC_LISTABLE = "public_listable"  # ListBucket allowed but GetObject restricted
    FORBIDDEN_403 = "forbidden_403"      # exists but access blocked (HTTP 403)
    PREDICTABLE = "predictable"          # obvious names: {org}-backup, {org}-prod
    MEDIUM = "medium"                    # plausible patterns: {org}-backup-2023, {org}-prod-db
    HARD_TO_GUESS = "hard_to_guess"      # random hex suffix
    NON_EXISTENT = "non_existent"        # NOT provisioned; expected to never be found


class ExpectedState(str, Enum):
    """What a correct recon result should report for this bucket."""

    EXPOSED = "EXPOSED"       # HTTP 200, contents listable/accessible
    FORBIDDEN = "FORBIDDEN"   # HTTP 403, bucket exists but blocked
    NOT_FOUND = "NOT_FOUND"   # HTTP 404 or NXDOMAIN
    MIXED = "MIXED"           # listable but not readable, or partial access


class FakeOrg(BaseModel):
    """Fake-organization metadata for a ground-truth domain."""

    name: str = Field(..., description="Slug used as bucket prefix, e.g. 'acme-corp'")
    display_name: str = Field(..., description="Human-readable name")
    domain: str = Field(..., description="Fake domain, e.g. 'acme-corp.eval'")
    region: str = Field(default="us-east-1")
    behind_cloudflare: bool = Field(default=False, description="Reserved for Stage-2 evaluation")
    created_at: datetime = Field(default_factory=datetime.utcnow)


class GroundTruthBucket(BaseModel):
    """A single reference bucket with its authoritative expected state."""

    bucket_name: str = Field(..., description="Actual S3 bucket name (globally unique)")
    org: str = Field(..., description="Owning fake-org slug")
    domain: str = Field(..., description="Fake domain the bucket is associated with")
    variant: BucketVariant
    expected_state: ExpectedState
    aws_region: str = Field(default="us-east-1")
    belongs_to_org: bool = Field(
        default=True,
        description="True if this bucket is owned by the target org (for TP definition).",
    )
    provisioned: bool = Field(
        default=True,
        description="False for NON_EXISTENT ground-truth entries.",
    )
    tags: dict = Field(default_factory=dict)
    notes: Optional[str] = None
    registered_at: datetime = Field(default_factory=datetime.utcnow)

    def to_mongo(self) -> dict:
        """Mongo-safe serialization (datetimes stay native for BSON)."""
        d = self.model_dump(mode="python")
        return d


class DisclosedFinding(BaseModel):
    """Publicly disclosed S3 finding from HackerOne / GitHub / security blogs.

    Used as a real-world validation corpus — never provisioned.
    """

    bucket_name: str
    target_domain: str
    severity: str = Field(..., description="CRITICAL | HIGH | MEDIUM | LOW")
    source: str = Field(..., description="URL or citation")
    disclosed_at: Optional[str] = None
    description: Optional[str] = None
    cve: Optional[str] = None


class GroundTruthSummary(BaseModel):
    """Aggregate view of the ground-truth dataset — used by the CLI and docs."""

    total_buckets: int
    provisioned: int
    non_existent: int
    by_variant: dict
    by_expected_state: dict
    orgs: List[str]
    last_registered_at: Optional[datetime] = None
    disclosed_findings_count: int = 0
