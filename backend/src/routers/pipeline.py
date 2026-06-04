import asyncio
import json
from datetime import datetime

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator
from typing import Optional

from ..database import save_scan_result
from ..recon.recon_pipeline import run_s3_recon_pipeline
from ..validation import TargetValidationError, validate_fqdn

router = APIRouter(tags=["S3 Pipeline"])

_ALLOWED_PROFILES = {"full", "passive", "dryrun"}


class ReconPipelineRequest(BaseModel):
    domain: str = Field(..., description="Target domain to scan", min_length=1)
    scan_profile: Optional[str] = Field(
        default="full",
        description="Scan profile: 'full' (all 7 stages), 'passive' (stages 1-3), or 'dryrun' (stages 1-5)",
    )

    @field_validator("domain", mode="before")
    @classmethod
    def _validate_domain(cls, v: object) -> str:
        try:
            return validate_fqdn(v)
        except TargetValidationError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("scan_profile", mode="before")
    @classmethod
    def _normalise_scan_profile(cls, v: object) -> str:
        val = (str(v) if v is not None else "full").strip().lower()
        return val if val in _ALLOWED_PROFILES else "full"


def _to_plain(obj):
    """Best-effort conversion of pydantic / dataclass / dict-like objects to plain dicts."""
    if obj is None:
        return None
    if hasattr(obj, "model_dump"):
        try:
            return obj.model_dump()
        except Exception:
            pass
    if hasattr(obj, "dict"):
        try:
            return obj.dict()
        except Exception:
            pass
    if hasattr(obj, "__dict__"):
        return {k: _to_plain(v) for k, v in vars(obj).items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [_to_plain(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _to_plain(v) for k, v in obj.items()}
    return obj


def _compute_pipeline_risk(exposed_assets) -> int:
    if not exposed_assets:
        return 0
    exposed_count = sum(1 for b in exposed_assets if getattr(b, "status", "") == "EXPOSED")
    return max(0, min(100, exposed_count * 15))


async def _save_pipeline_scan(domain: str, pipeline_result) -> None:
    """Persist full pipeline results: every stage, risk score, execution metrics, AI report."""
    stage1 = getattr(pipeline_result, "stage1", None)
    stage2 = getattr(pipeline_result, "stage2", None)
    stage3 = getattr(pipeline_result, "stage3", None)
    stage4 = getattr(pipeline_result, "stage4", None)
    stage5 = getattr(pipeline_result, "stage5", None)
    stage6 = getattr(pipeline_result, "stage6", None)
    stage7 = getattr(pipeline_result, "stage7", None)

    exposed = getattr(stage6, "exposed_assets", []) or []
    misses = getattr(stage6, "misses_and_errors", []) or []
    probe_results = getattr(stage6, "probe_results", []) or []
    probe_map = {getattr(p, "name", None): p for p in probe_results}

    def _serialise_bucket(b, is_miss: bool):
        bucket_name = getattr(b, "bucket", None)
        probe = probe_map.get(bucket_name)
        http_status = getattr(b, "http_status", None) or getattr(b, "httpStatus", None)
        status_raw = getattr(b, "status", None) or "UNKNOWN"
        severity = (
            "HIGH" if status_raw == "EXPOSED"
            else "LOW" if status_raw == "ACCESS_DENIED"
            else "INFO"
        )
        return {
            "name": bucket_name,
            "httpStatus": http_status,
            "status": "EXPOSED" if status_raw == "EXPOSED" else ("SECURE" if status_raw == "ACCESS_DENIED" else "BLIND"),
            "raw_status": status_raw,
            "severity": severity,
            "provider": "AWS S3",
            "aws_region": getattr(probe, "aws_region", None) if probe else None,
            "discoveryMethod": "Deterministic-OSINT",
            "discoverySource": getattr(b, "discoverySource", None) or "Fuzzing",
            "findings": getattr(b, "reason", None),
            "has_sensitive_data": False,
            "sampled_files": _to_plain(getattr(probe, "sampled_files", []) if probe else []),
            "is_miss": is_miss,
        }

    results = [_serialise_bucket(b, False) for b in exposed if getattr(b, "http_status", None) in (200, 403)]
    results += [_serialise_bucket(b, True) for b in misses if getattr(b, "http_status", None) in (200, 403)]

    resolved_hosts_plain = _to_plain(getattr(stage5, "resolved_hosts", []) or [])
    recon_records = []
    for h in resolved_hosts_plain or []:
        if not h or not h.get("is_live"):
            continue
        cname = h.get("cname_target")
        ips = h.get("ip_addresses") or []
        recon_records.append({
            "subdomain": h.get("host"),
            "cname_target": cname,
            "ip_addresses": ips,
            "recordType": "CNAME" if cname else ("IP" if ips else "UNKNOWN"),
            "value": cname or (ips[0] if ips else "—"),
            "provider": "AWS" if h.get("aws_s3_cname_match") else "Unknown",
        })

    risk_score = _compute_pipeline_risk(exposed)
    bucket_analyses = _to_plain(getattr(stage7, "bucket_analyses", []) or [])

    await save_scan_result("pipeline_scans", {
        "kind": "pipeline",
        "domain": domain,
        "scanned_at": datetime.utcnow().isoformat() + "Z",
        "results": results,
        "recon_records": recon_records,
        "subdomains_found": len(getattr(stage3, "merged_subdomains", []) or []),
        "active_subdomains": list(getattr(stage1, "active_subdomains", []) or []),
        "favicon_hash": getattr(stage2, "favicon_hash", None),
        "candidate_origin_ips": list(getattr(stage2, "candidate_origin_ips", []) or []),
        "merged_subdomains": list(getattr(stage3, "merged_subdomains", []) or []),
        "bucket_candidates": list(getattr(stage4, "bucket_candidates", []) or []),
        "resolved_hosts": resolved_hosts_plain,
        "buckets_analyzed": getattr(stage7, "buckets_analyzed", 0) or 0,
        "buckets_with_sensitive_files": getattr(stage7, "buckets_with_sensitive_files", 0) or 0,
        "bucket_analyses": bucket_analyses,
        "execution_metrics": _to_plain(getattr(pipeline_result, "execution_metrics", None)),
        "riskScore": risk_score,
        "ai_summary": getattr(stage7, "executive_summary_markdown", "") or "",
        "ai_remediation": bucket_analyses,
        "ai_source": "pipeline",
    })


@router.post("/recon/s3-pipeline")
async def run_recon_pipeline(request: ReconPipelineRequest):
    """
    End-to-end 7-stage S3 recon pipeline:
    DNS → Favicon/Shodan → Passive DNS + Permutation → Fuzzing + JS →
    DNS Resolution → S3 Probing → Hybrid Risk Analysis
    """
    try:
        result = await run_s3_recon_pipeline(request.domain, scan_profile=request.scan_profile)
        await _save_pipeline_scan(request.domain, result)
        return result.to_dict()
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"S3 recon pipeline failed: {str(e)}") from e


@router.post("/recon/s3-pipeline/report")
async def run_recon_pipeline_json_report(request: ReconPipelineRequest):
    """Return the full structured JSON report with all findings."""
    try:
        result = await run_s3_recon_pipeline(request.domain, scan_profile=request.scan_profile)
        await _save_pipeline_scan(request.domain, result)
        return json.loads(result.to_json())
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"S3 recon pipeline report failed: {str(e)}") from e


@router.websocket("/ws/scan")
async def ws_scan(websocket: WebSocket):
    """WebSocket endpoint for real-time pipeline progress + findings."""
    await websocket.accept()
    try:
        init_raw = await websocket.receive_text()
        try:
            init_payload = json.loads(init_raw or "{}")
        except Exception as exc:
            await websocket.send_json({"type": "error", "message": f"Invalid JSON payload: {exc}"})
            await websocket.close(code=1003)
            return

        try:
            domain = validate_fqdn(init_payload.get("domain"))
        except TargetValidationError as exc:
            await websocket.send_json({"type": "error", "message": str(exc)})
            await websocket.close(code=1008)
            return

        scan_profile = str(init_payload.get("scan_profile") or "full").strip().lower()
        if scan_profile not in _ALLOWED_PROFILES:
            scan_profile = "full"

        async def ws_send_update(event_type: str, data: dict) -> None:
            await websocket.send_json({"type": event_type, **(data or {})})

        result = await run_s3_recon_pipeline(
            domain=domain, scan_profile=scan_profile, send_update=ws_send_update,
        )
        await _save_pipeline_scan(domain, result)
        report = json.loads(result.to_json())
        report["executive_summary_markdown"] = result.stage7.executive_summary_markdown
        await websocket.send_json({"type": "complete", "report": report, "pipeline": result.to_dict()})
    except WebSocketDisconnect:
        return
    except Exception as exc:
        await websocket.send_json({"type": "error", "message": f"S3 recon pipeline failed: {exc}"})
    finally:
        try:
            await websocket.close()
        except Exception:
            pass


@router.get("/recon/s3-pipeline/stream")
async def run_recon_pipeline_stream(domain: str, scan_profile: str = "full"):
    """SSE endpoint streaming real-time pipeline progress (events: progress, result, done)."""
    try:
        target = validate_fqdn(domain)
    except TargetValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    profile = (scan_profile or "full").strip().lower()
    if profile not in _ALLOWED_PROFILES:
        profile = "full"

    async def event_gen():
        queue: asyncio.Queue = asyncio.Queue()

        async def progress_cb(payload: dict) -> None:
            await queue.put(("progress", payload))

        async def run_pipeline_task() -> None:
            try:
                result = await run_s3_recon_pipeline(target, progress_cb=progress_cb, scan_profile=profile)
                await _save_pipeline_scan(target, result)
                await queue.put(("result", result.to_dict()))
            except Exception as exc:
                await queue.put(("error", {"message": str(exc)}))
            finally:
                await queue.put(("done", {"message": "stream-finished"}))

        task = asyncio.create_task(run_pipeline_task())
        try:
            while True:
                event_name, payload = await queue.get()
                data = json.dumps(payload, ensure_ascii=False)
                yield f"event: {event_name}\ndata: {data}\n\n"
                if event_name == "done":
                    break
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
    )
