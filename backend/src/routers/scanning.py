from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator

from ..config import settings
from ..database import save_scan_result, get_scan_results
from ..scan.bucket_prober import probe_buckets_async, BucketProbeResult
from ..dlp.sensitivity_analyzer import analyze_sensitivity, SensitivityResult
from ..ai.final_reporter import generate_management_report
from ..validation import (
    DIRECT_BUCKET_SENTINEL,
    TargetValidationError,
    ensure_identifier_str,
    validate_bucket_list,
    validate_fqdn,
)

router = APIRouter(tags=["Scanning"])

_ALLOWED_KINDS = {"probe", "pipeline", "all"}
_MAX_SCAN_LIMIT = 500


# --- Models ---

class ProbeBucketsRequest(BaseModel):
    domain: str = Field(..., description="Target domain", min_length=1)
    candidates: List[str] = Field(default_factory=list, description="Bucket name candidates to probe")

    @field_validator("domain", mode="before")
    @classmethod
    def _validate_domain(cls, v: object) -> str:
        try:
            # The frontend's "direct bucket probe" flow sends a known
            # sentinel because there is no domain context to validate.
            s = ensure_identifier_str(v, "domain")
            if s == DIRECT_BUCKET_SENTINEL:
                return s
            return validate_fqdn(s)
        except TargetValidationError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("candidates", mode="before")
    @classmethod
    def _validate_candidates(cls, v: object) -> List[str]:
        try:
            return validate_bucket_list(v or [])
        except TargetValidationError as exc:
            raise ValueError(str(exc)) from exc


class SampledFileOut(BaseModel):
    key: str
    size: int
    content_preview: str


class MitreTagOut(BaseModel):
    pattern_name: str
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique_name: str


class BucketResultItem(BaseModel):
    id: str
    name: str
    status: str
    provider: str
    severity: str
    discoveryMethod: str
    discoverySource: str = "Fuzzing"
    httpStatus: int
    findings: Optional[str] = None
    aws_region: Optional[str] = None
    timestamp: str
    has_sensitive_data: bool = False
    sensitivity_reason: str = ""
    sampled_files: List[SampledFileOut] = Field(default_factory=list)
    mitre_tags: List[MitreTagOut] = Field(default_factory=list)


class ProbeBucketsResponse(BaseModel):
    buckets: List[BucketResultItem]
    riskScore: int
    management_summary: str = ""
    remediation_cli: str = ""
    report_source: str = "fallback"


# --- Helpers ---

def _compute_severity(exposed: bool, has_sensitive: bool, list_error: Optional[str]) -> str:
    if not exposed:
        return "LOW" if list_error else "INFO"
    return "CRITICAL" if has_sensitive else "HIGH"


def _compute_risk_score(bucket_results: List[BucketResultItem]) -> int:
    if not bucket_results:
        return 0
    critical = sum(1 for b in bucket_results if b.severity == "CRITICAL")
    high = sum(1 for b in bucket_results if b.severity == "HIGH")
    exposed_count = sum(1 for b in bucket_results if b.status == "EXPOSED")
    return max(0, min(100, exposed_count * 5 + critical * 35 + high * 15))


# --- Endpoints ---

@router.post("/scan/probe-buckets", response_model=ProbeBucketsResponse)
async def probe_buckets(request: ProbeBucketsRequest):
    """Probe bucket candidates, run DLP analysis, return risk score + AI report."""
    try:
        candidates = [c.strip().lower() for c in request.candidates if c and c.strip()]
        if not candidates:
            return ProbeBucketsResponse(buckets=[], riskScore=0)

        probe_results: List[BucketProbeResult] = await probe_buckets_async(
            bucket_names=candidates,
            max_concurrent=min(20, settings.max_threads),
        )

        bucket_items: List[BucketResultItem] = []
        for i, pr in enumerate(probe_results):
            combined_text = "".join(sf.content_full + "\n" for sf in pr.sampled_files if sf.content_full)
            file_samples = [(sf.key, sf.size) for sf in pr.sampled_files]

            if not file_samples:
                sensitivity = SensitivityResult(
                    has_sensitive_data=False,
                    sensitivity_reason="No files were downloaded for analysis.",
                    matched_categories=[],
                )
            else:
                sensitivity = analyze_sensitivity(
                    combined_text, use_genai=False, file_samples=file_samples, log_detail=True,
                )

            status = "EXPOSED" if pr.exposed else ("SECURE" if pr.http_status in (403, 404) else "BLIND")
            severity = _compute_severity(pr.exposed, sensitivity.has_sensitive_data, pr.list_error)
            findings_parts = [p for p in [pr.list_error, sensitivity.sensitivity_reason] if p]

            bucket_items.append(BucketResultItem(
                id=f"bucket-{i}-{pr.name}",
                name=pr.name,
                status=status,
                provider="AWS S3",
                severity=severity,
                discoveryMethod="Deterministic-OSINT",
                discoverySource="Fuzzing",
                httpStatus=pr.http_status,
                findings="; ".join(findings_parts) if findings_parts else None,
                aws_region=pr.aws_region,
                timestamp=datetime.utcnow().isoformat() + "Z",
                has_sensitive_data=sensitivity.has_sensitive_data,
                sensitivity_reason=sensitivity.sensitivity_reason,
                sampled_files=[
                    SampledFileOut(key=sf.key, size=sf.size, content_preview=sf.content_preview[:500])
                    for sf in pr.sampled_files
                ],
                mitre_tags=[
                    MitreTagOut(
                        pattern_name=t.pattern_name,
                        mitre_tactic=t.mitre_tactic,
                        mitre_technique_id=t.mitre_technique_id,
                        mitre_technique_name=t.mitre_technique_name,
                    )
                    for t in sensitivity.mitre_tags
                ],
            ))

        risk_score = _compute_risk_score(bucket_items)
        report_summary, remediation_cli, report_source = generate_management_report(
            findings=[b.model_dump() for b in bucket_items]
        )

        await save_scan_result("probe_scans", {
            "kind": "probe",
            "domain": request.domain,
            "scanned_at": datetime.utcnow().isoformat() + "Z",
            "results": [
                {
                    "id": b.id,
                    "name": b.name,
                    "httpStatus": b.httpStatus,
                    "status": b.status,
                    "severity": b.severity,
                    "provider": b.provider,
                    "aws_region": b.aws_region,
                    "discoveryMethod": b.discoveryMethod,
                    "discoverySource": b.discoverySource,
                    "has_sensitive_data": b.has_sensitive_data,
                    "sensitivity_reason": b.sensitivity_reason,
                    "findings": b.findings,
                    "timestamp": b.timestamp,
                    "sampled_files": [sf.model_dump() for sf in b.sampled_files],
                    "mitre_tags": [mt.model_dump() for mt in b.mitre_tags],
                }
                for b in bucket_items if b.httpStatus in (200, 403)
            ],
            "candidate_count": len(candidates),
            "bucket_count": len(bucket_items),
            "riskScore": risk_score,
            "ai_summary": report_summary,
            "ai_remediation": remediation_cli,
            "ai_source": report_source,
        })

        return ProbeBucketsResponse(
            buckets=bucket_items,
            riskScore=risk_score,
            management_summary=report_summary,
            remediation_cli=remediation_cli,
            report_source=report_source,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Probe buckets failed: {str(e)}") from e


@router.get("/scans")
async def list_scans(kind: str = "probe", limit: int = 100):
    """Return stored scan results.

    kind:
      - 'probe'    — only probe_scans collection
      - 'pipeline' — only pipeline_scans collection
      - 'all'      — merged + sorted newest first across both collections
    """
    kind = (kind or "probe").strip().lower()
    if kind not in _ALLOWED_KINDS:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid kind {kind!r}; allowed values: {sorted(_ALLOWED_KINDS)}.",
        )
    if not isinstance(limit, int) or limit < 1 or limit > _MAX_SCAN_LIMIT:
        raise HTTPException(
            status_code=422,
            detail=f"limit must be an integer in [1, {_MAX_SCAN_LIMIT}].",
        )
    if kind == "all":
        probe = await get_scan_results("probe_scans", limit=limit)
        pipeline = await get_scan_results("pipeline_scans", limit=limit)
        for s in probe:
            s.setdefault("kind", "probe")
        for s in pipeline:
            s.setdefault("kind", "pipeline")
        merged = probe + pipeline
        merged.sort(key=lambda s: s.get("scanned_at", ""), reverse=True)
        merged = merged[:limit]
        return {"kind": "all", "scans": merged, "count": len(merged)}

    collection = "pipeline_scans" if kind == "pipeline" else "probe_scans"
    results = await get_scan_results(collection, limit=limit)
    for s in results:
        s.setdefault("kind", "pipeline" if kind == "pipeline" else "probe")
    return {"kind": kind, "scans": results, "count": len(results)}
