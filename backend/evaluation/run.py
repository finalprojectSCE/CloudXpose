"""CLI entry point for the evaluation framework.

Examples:
    # Run the classification metrics on the default ground-truth collection
    python -m evaluation.run --dataset ground_truth --targets all

    # Compute metrics against a specific kind of pipeline result
    python -m evaluation.run --dataset ground_truth --scan-kind probe

    # Emit JSON (default is pretty-printed summary)
    python -m evaluation.run --json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from typing import Any, Dict, List, Optional

from src.database import get_db

from .ground_truth.register import COLL_BUCKETS
from .metrics import classification_report


logger = logging.getLogger(__name__)

COLL_SCANS_PROBE = "probe_scans"
COLL_SCANS_PIPELINE = "pipeline_scans"


async def load_ground_truth(targets: Optional[List[str]] = None) -> List[dict]:
    db = get_db()
    query: Dict[str, Any] = {}
    if targets and "all" not in targets:
        query["org"] = {"$in": targets}
    cursor = db[COLL_BUCKETS].find(query, {"_id": 0})
    return await cursor.to_list(length=None)


async def load_findings(scan_kind: str, targets: Optional[List[str]] = None) -> List[dict]:
    """Flatten stored scan documents into one finding per bucket.

    Each record has ``bucket_name`` + ``classified_state`` + ``source_scan_domain``.
    """
    db = get_db()
    collection = COLL_SCANS_PIPELINE if scan_kind == "pipeline" else COLL_SCANS_PROBE
    cursor = db[collection].find({}, {"_id": 0})
    scans = await cursor.to_list(length=None)

    target_set = None if (not targets or "all" in targets) else set(targets)

    flat: List[dict] = []
    for s in scans:
        domain = s.get("domain", "")
        if target_set and domain not in target_set:
            continue
        for b in s.get("results", []) or []:
            name = b.get("name")
            if not name:
                continue
            status = (b.get("status") or "").upper()
            # Map the pipeline's status vocabulary onto ground-truth labels.
            if status == "EXPOSED":
                classified = "EXPOSED"
            elif status in {"SECURE", "BLIND"}:
                classified = "FORBIDDEN"
            elif status == "NOT_FOUND":
                classified = "NOT_FOUND"
            else:
                classified = status or "UNKNOWN"
            flat.append({
                "bucket_name": name,
                "classified_state": classified,
                "source_scan_domain": domain,
                "severity": b.get("severity"),
                "has_sensitive_data": b.get("has_sensitive_data", False),
            })
    return flat


def format_report(report, *, as_json: bool) -> str:
    if as_json:
        return json.dumps(report.as_dict(), indent=2, default=str)

    cm = report.confusion
    lines = [
        "=" * 70,
        "  S3 Recon Pipeline — Classification Report",
        "=" * 70,
        f"  Support (total ground-truth items): {report.support}",
        "",
        "  Confusion matrix",
        f"    TP: {cm.tp:>5}     FP: {cm.fp:>5}",
        f"    FN: {cm.fn:>5}     TN: {cm.tn:>5}",
        "",
        "  Metric        value   95% CI                n      std",
        f"  Precision   {report.precision.value:6.3f}   [{report.precision.ci_low:5.3f}, {report.precision.ci_high:5.3f}]   {report.precision.n:>5}   {report.precision.std_dev or 0:.3f}",
        f"  Recall      {report.recall.value:6.3f}   [{report.recall.ci_low:5.3f}, {report.recall.ci_high:5.3f}]   {report.recall.n:>5}   {report.recall.std_dev or 0:.3f}",
        f"  F1          {report.f1.value:6.3f}   [{report.f1.ci_low:5.3f}, {report.f1.ci_high:5.3f}]   {report.f1.n:>5}   {report.f1.std_dev or 0:.3f}",
        f"  Accuracy    {report.accuracy.value:6.3f}   [{report.accuracy.ci_low:5.3f}, {report.accuracy.ci_high:5.3f}]   {report.accuracy.n:>5}   {report.accuracy.std_dev or 0:.3f}",
        f"  Specificity {report.specificity.value:6.3f}   [{report.specificity.ci_low:5.3f}, {report.specificity.ci_high:5.3f}]   {report.specificity.n:>5}   {report.specificity.std_dev or 0:.3f}",
    ]
    if report.per_variant:
        lines.append("")
        lines.append("  Per-variant recall")
        for variant, sub in sorted(report.per_variant.items()):
            lines.append(
                f"    {variant:<18} recall={sub.recall.value:5.3f} "
                f"[{sub.recall.ci_low:5.3f},{sub.recall.ci_high:5.3f}]  n={sub.recall.n}"
            )
    lines.append("=" * 70)
    return "\n".join(lines)


async def _run(args: argparse.Namespace) -> int:
    gt = await load_ground_truth(args.targets)
    if not gt:
        logger.error("No ground-truth entries found. Run register.py first.")
        return 1
    findings = await load_findings(args.scan_kind, args.targets)

    report = classification_report(gt, findings, per_variant=True)
    print(format_report(report, as_json=args.json))

    if args.save:
        db = get_db()
        doc = {"dataset": args.dataset, "scan_kind": args.scan_kind, "report": report.as_dict()}
        await db["evaluation_reports"].insert_one(doc)
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="evaluation.run", description="Run the evaluation framework.")
    parser.add_argument("--dataset", default="ground_truth", help="Dataset tag for result tracking.")
    parser.add_argument(
        "--targets",
        nargs="+",
        default=["all"],
        help="Fake-org names to include, or 'all' (default).",
    )
    parser.add_argument("--scan-kind", choices=["probe", "pipeline"], default="probe")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of formatted report.")
    parser.add_argument("--save", action="store_true", help="Persist the report to Mongo.")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
    sys.exit(asyncio.run(_run(args)))


if __name__ == "__main__":
    main()
