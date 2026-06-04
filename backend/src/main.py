"""FastAPI application entry point."""
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .config import settings
from .database import get_client
from .routers import analytics, dns, evaluation, pipeline, reports, scanning, genai

app = FastAPI(
    title="Next-Gen Cloud Vulnerability Scanner API",
    description="Hybrid OSINT + GenAI cloud asset discovery with advanced WAF/CDN evasion",
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(dns.router)
app.include_router(pipeline.router)
app.include_router(scanning.router)
app.include_router(genai.router)
app.include_router(analytics.router)
app.include_router(evaluation.router)
app.include_router(reports.router)


@app.on_event("startup")
async def startup_db():
    get_client()


@app.get("/health", tags=["System"])
async def health_check():
    return {"status": "healthy", "version": "0.2.0"}


@app.get("/", tags=["System"])
async def root():
    return {
        "message": "Next-Gen Cloud Vulnerability Scanner API",
        "version": "0.2.0",
        "endpoints": {
            "health": "/health",
            "dns_recon": "/recon/dns",
            "s3_recon_pipeline": "/recon/s3-pipeline",
            "s3_recon_pipeline_stream": "/recon/s3-pipeline/stream?domain=example.com",
            "s3_recon_pipeline_report": "/recon/s3-pipeline/report",
            "genai_buckets": "/genai/buckets",
            "probe_buckets": "/scan/probe-buckets",
            "scans": "/scans",
            "analytics_metrics": "/analytics/metrics",
        },
    }


def run_server():
    uvicorn.run(app, host=settings.host, port=settings.port, reload=True)


if __name__ == "__main__":
    run_server()
