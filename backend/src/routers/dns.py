from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator
from typing import List, Optional

from ..recon.dns_resolver import DNSResolver
from ..recon.js_scraper import discover_live_subdomains, scrape_s3_hosts_from_live_subdomains
from ..validation import TargetValidationError, validate_fqdn

router = APIRouter(prefix="/recon", tags=["DNS Recon"])


class DNSReconRequest(BaseModel):
    domain: str = Field(..., description="Target domain to scan", min_length=1)

    @field_validator("domain", mode="before")
    @classmethod
    def _validate_domain(cls, v: object) -> str:
        try:
            return validate_fqdn(v)
        except TargetValidationError as exc:
            raise ValueError(str(exc)) from exc


class SubdomainRecord(BaseModel):
    subdomain: str
    provider: str
    cname_target: Optional[str] = None
    ip_addresses: List[str] = []


class DNSReconResponse(BaseModel):
    domain: str
    records: List[SubdomainRecord]
    live_subdomains: List[str] = Field(default_factory=list)
    js_discovered_bucket_hosts: List[str] = Field(default_factory=list)


@router.post("/dns", response_model=DNSReconResponse)
async def dns_reconnaissance(request: DNSReconRequest):
    """Discover subdomains, resolve CNAMEs, identify cloud providers, scrape JS for S3 hosts."""
    try:
        domain = request.domain  # already validated & normalised by Pydantic
        resolver = DNSResolver()
        records = await resolver.discover_subdomains_async(domain)

        response_records = [
            SubdomainRecord(
                subdomain=r.subdomain,
                provider=r.provider,
                cname_target=r.cname_target,
                ip_addresses=r.ip_addresses or [],
            )
            for r in records
        ]

        live_subdomains = await discover_live_subdomains([r.subdomain for r in records])
        js_bucket_hosts = await scrape_s3_hosts_from_live_subdomains(live_subdomains)
        return DNSReconResponse(
            domain=domain,
            records=response_records,
            live_subdomains=live_subdomains,
            js_discovered_bucket_hosts=js_bucket_hosts,
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"DNS reconnaissance failed: {str(e)}")
