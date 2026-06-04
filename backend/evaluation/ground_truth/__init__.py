"""Controlled ground-truth dataset for evaluating the S3 recon pipeline.

Provisioning is handled by Terraform (see ``terraform/``).
Registration into MongoDB is handled by :mod:`evaluation.ground_truth.register`.
"""

from .models import (
    BucketVariant,
    ExpectedState,
    GroundTruthBucket,
    DisclosedFinding,
    FakeOrg,
)

__all__ = [
    "BucketVariant",
    "ExpectedState",
    "GroundTruthBucket",
    "DisclosedFinding",
    "FakeOrg",
]
