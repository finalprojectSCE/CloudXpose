"""Statistics for recon-pipeline evaluation.

Primary entry points:
  - :func:`classification.confusion_matrix` — TP/FP/TN/FN against ground truth
  - :func:`classification.classification_report` — P/R/F1 with Wilson CIs
  - :func:`agreement.cohens_kappa` — inter-rater agreement
  - :func:`agreement.jaccard_similarity` — set-overlap between two finding lists
"""

from .classification import (
    ConfusionMatrix,
    ClassificationReport,
    MetricWithCI,
    wilson_interval,
    confusion_matrix,
    classification_report,
)
from .agreement import (
    McNemarResult,
    cohens_kappa,
    jaccard_matrix,
    jaccard_similarity,
    mcnemar_test,
)

__all__ = [
    "ConfusionMatrix",
    "ClassificationReport",
    "MetricWithCI",
    "wilson_interval",
    "confusion_matrix",
    "classification_report",
    "cohens_kappa",
    "jaccard_similarity",
    "jaccard_matrix",
    "mcnemar_test",
    "McNemarResult",
]
