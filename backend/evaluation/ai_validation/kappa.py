"""Cohen's Kappa between Gemini's labels and a human analyst's labels.

Per spec §5, the minimum dataset size is 50 cases. The human labels live in
``data/human_labels.json`` with entries ``{bucket_name, human_label}``; the
module re-sends the same prompts to Gemini and computes agreement.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional

from ..metrics.agreement import KappaResult, cohens_kappa
from .token_audit import FilteredCase, _call_gemini

logger = logging.getLogger(__name__)

DEFAULT_LABELS_PATH = Path(__file__).parent / "data" / "human_labels.json"


@dataclass
class GeminiLabel:
    bucket_name: str
    human_label: str
    gemini_label: str

    def as_dict(self) -> dict:
        return asdict(self)


def load_human_labels(path: Path = DEFAULT_LABELS_PATH) -> List[dict]:
    """Load the curated human-labeled corpus.

    Schema: ``[{bucket_name, http_status, status, severity, content_preview,
               source_scan_domain, human_label}, ...]``
    """
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _label_to_filtered_case(item: dict) -> FilteredCase:
    return FilteredCase(
        bucket_name=item["bucket_name"],
        http_status=item.get("http_status"),
        status=item.get("status", "UNKNOWN"),
        severity=item.get("severity"),
        content_preview=item.get("content_preview"),
        source_scan_domain=item.get("source_scan_domain"),
    )


async def gemini_vs_human_kappa(
    labels: Optional[List[dict]] = None,
    *,
    concurrency: int = 5,
    model: Optional[str] = None,
    call_gemini: Optional[Callable[[str], "asyncio.Future[str]"]] = None,
) -> Dict:
    """Re-query Gemini on the same cases and compute Cohen's Kappa.

    Returns a dict with the KappaResult + per-case labels so the dashboard
    can render a contingency table.
    """
    if labels is None:
        labels = load_human_labels()

    if len(labels) < 50:
        logger.warning(
            "Only %d labelled cases — spec requires ≥50 for a reliable Kappa.",
            len(labels),
        )

    call = call_gemini or (lambda p: _call_gemini(p, model=model))
    sem = asyncio.Semaphore(concurrency)
    per_case: List[GeminiLabel] = []

    async def _one(item: dict) -> None:
        async with sem:
            case = _label_to_filtered_case(item)
            try:
                ai = await call(case.to_prompt())
            except Exception as exc:  # noqa: BLE001
                logger.warning("Gemini call failed: %s", exc)
                ai = "ERROR"
            per_case.append(GeminiLabel(
                bucket_name=item["bucket_name"],
                human_label=item["human_label"].upper(),
                gemini_label=ai.upper(),
            ))

    await asyncio.gather(*[_one(l) for l in labels])

    # Exclude ERROR responses from the kappa computation — they're not a label.
    usable = [p for p in per_case if p.gemini_label != "ERROR"]
    human = [p.human_label for p in usable]
    gemini = [p.gemini_label for p in usable]
    result: KappaResult = cohens_kappa(human, gemini)

    return {
        "kappa": result.as_dict(),
        "usable_count": len(usable),
        "errored_count": len(per_case) - len(usable),
        "per_case": [p.as_dict() for p in per_case],
    }
