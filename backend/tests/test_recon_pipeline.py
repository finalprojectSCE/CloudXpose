"""Unit tests for src/recon/recon_pipeline.py.

The full async pipeline orchestration depends on the live network — these
tests target the deterministic helpers that classify probe results, extract
S3 buckets from CNAMEs, normalize hosts, generate fuzz candidates, and
serialize ReconPipelineResult to JSON.
"""
from __future__ import annotations

import json

from src.recon.recon_pipeline import (
    BucketExposure,
    ReconPipelineResult,
    SILENT_FAILURES,
    Stage1Result,
    Stage2Result,
    Stage3Result,
    Stage4Result,
    Stage5Result,
    Stage6Result,
    Stage7Result,
    _bucket_exposure_from_probe,
    _bump_silent_failure,
    _extract_bucket_from_s3_cname,
    _extract_host_from_url,
    _fuzz_custom_subdomains,
    _tokenize_subdomain_labels,
    _unique,
    snapshot_silent_failures,
)
from src.scan.bucket_prober import BucketProbeResult


# ---------------------------------------------------------------------------
# _unique
# ---------------------------------------------------------------------------
class TestUnique:
    def test_dedups_preserving_order(self) -> None:
        assert _unique(["a", "b", "a", "c", "b"]) == ["a", "b", "c"]

    def test_normalizes_case_and_trailing_dot(self) -> None:
        assert _unique(["Foo.com.", "foo.com", "FOO.COM"]) == ["foo.com"]

    def test_filters_empty_and_whitespace(self) -> None:
        assert _unique(["", "  ", None, "x"]) == ["x"]  # type: ignore[list-item]


# ---------------------------------------------------------------------------
# Silent-failure counters
# ---------------------------------------------------------------------------
class TestSilentFailures:
    def setup_method(self) -> None:
        SILENT_FAILURES.clear()

    def teardown_method(self) -> None:
        SILENT_FAILURES.clear()

    def test_bump_increments(self) -> None:
        _bump_silent_failure("wayback_timeout")
        _bump_silent_failure("wayback_timeout")
        _bump_silent_failure("wayback_error")
        assert SILENT_FAILURES == {"wayback_timeout": 2, "wayback_error": 1}

    def test_snapshot_returns_copy_and_clears(self) -> None:
        _bump_silent_failure("dns_bulk_timeout")
        snap = snapshot_silent_failures()
        assert snap == {"dns_bulk_timeout": 1}
        assert SILENT_FAILURES == {}
        # Mutating the snapshot must not affect the live dict.
        snap["dns_bulk_timeout"] = 99
        assert SILENT_FAILURES == {}


# ---------------------------------------------------------------------------
# _extract_host_from_url
# ---------------------------------------------------------------------------
class TestExtractHostFromUrl:
    def test_extracts_hostname(self) -> None:
        assert _extract_host_from_url("https://api.example.com/foo") == "api.example.com"

    def test_lowercases(self) -> None:
        assert _extract_host_from_url("HTTPS://API.EXAMPLE.COM") == "api.example.com"

    def test_returns_none_for_invalid(self) -> None:
        assert _extract_host_from_url("") is None
        assert _extract_host_from_url("not-a-url-at-all") is None


# ---------------------------------------------------------------------------
# _extract_bucket_from_s3_cname
# ---------------------------------------------------------------------------
class TestExtractBucketFromS3Cname:
    def test_classic_path_style_endpoint(self) -> None:
        assert (
            _extract_bucket_from_s3_cname("my-bucket.s3.amazonaws.com")
            == "my-bucket"
        )

    def test_regional_endpoint(self) -> None:
        assert (
            _extract_bucket_from_s3_cname("foo.s3.us-east-1.amazonaws.com")
            == "foo"
        )

    def test_website_endpoint(self) -> None:
        assert (
            _extract_bucket_from_s3_cname("foo.s3-website-us-west-2.amazonaws.com")
            == "foo"
        )

    def test_trailing_dot_handled(self) -> None:
        assert (
            _extract_bucket_from_s3_cname("my-bucket.s3.amazonaws.com.")
            == "my-bucket"
        )

    def test_non_s3_cname_returns_none(self) -> None:
        assert _extract_bucket_from_s3_cname("foo.cloudfront.net") is None
        assert _extract_bucket_from_s3_cname("") is None


# ---------------------------------------------------------------------------
# _bucket_exposure_from_probe
# ---------------------------------------------------------------------------
def _probe(**kwargs) -> BucketProbeResult:
    defaults = dict(
        name="b",
        base_url="https://b.s3.amazonaws.com",
        exposed=False,
        http_status=0,
        list_error=None,
        object_keys=[],
    )
    defaults.update(kwargs)
    return BucketProbeResult(**defaults)


class TestBucketExposureFromProbe:
    def test_none_probe_is_not_found(self) -> None:
        exp = _bucket_exposure_from_probe("b1", None, "Fuzzing")
        assert exp.status == "NOT_FOUND"
        assert exp.http_status == 0
        assert exp.discoverySource == "Fuzzing"

    def test_nxdomain_error_is_not_found(self) -> None:
        exp = _bucket_exposure_from_probe(
            "b1", _probe(list_error="NXDOMAIN: no such name"), "CNAME"
        )
        assert exp.status == "NOT_FOUND"
        assert exp.http_status == 404

    def test_dns_prefilter_error_is_not_found(self) -> None:
        exp = _bucket_exposure_from_probe(
            "b1", _probe(list_error="DNS prefilter: skipped"), "JS-Scraping"
        )
        assert exp.status == "NOT_FOUND"
        assert exp.http_status == 0

    def test_exposed_with_object_keys(self) -> None:
        exp = _bucket_exposure_from_probe(
            "b1",
            _probe(exposed=True, http_status=200, object_keys=["a.txt"]),
            "Fuzzing",
        )
        assert exp.status == "EXPOSED"
        assert exp.http_status == 200
        assert "listing confirmed" in exp.reason.lower()

    def test_exposed_via_object_read_non_200(self) -> None:
        exp = _bucket_exposure_from_probe(
            "b1",
            _probe(exposed=True, http_status=206, list_error="public object read"),
            "Fuzzing",
        )
        assert exp.status == "EXPOSED"
        assert exp.http_status == 206

    def test_403_access_denied(self) -> None:
        exp = _bucket_exposure_from_probe("b1", _probe(http_status=403), "Fuzzing")
        assert exp.status == "ACCESS_DENIED"
        assert exp.http_status == 403

    def test_404_not_found(self) -> None:
        exp = _bucket_exposure_from_probe("b1", _probe(http_status=404), "Fuzzing")
        assert exp.status == "NOT_FOUND"
        assert exp.http_status == 404

    def test_other_status_is_unknown(self) -> None:
        exp = _bucket_exposure_from_probe(
            "b1", _probe(http_status=500, list_error="server boom"), "Fuzzing"
        )
        assert exp.status == "UNKNOWN"
        assert exp.http_status == 500

    def test_reason_truncated_to_240_chars(self) -> None:
        long_err = "x" * 500
        exp = _bucket_exposure_from_probe(
            "b1", _probe(exposed=True, http_status=200, list_error=long_err), "F"
        )
        assert len(exp.reason) <= 240


# ---------------------------------------------------------------------------
# _tokenize_subdomain_labels
# ---------------------------------------------------------------------------
class TestTokenizeSubdomainLabels:
    def test_extracts_only_label_part(self) -> None:
        labels = _tokenize_subdomain_labels(
            ["api.example.com", "dev.assets.example.com"], "example.com"
        )
        assert set(labels) == {"api", "dev", "assets"}

    def test_apex_skipped(self) -> None:
        # The bare apex has no left side -> contributes nothing.
        assert _tokenize_subdomain_labels(["example.com"], "example.com") == []

    def test_out_of_scope_skipped(self) -> None:
        assert _tokenize_subdomain_labels(["api.other.com"], "example.com") == []

    def test_deduplicates(self) -> None:
        labels = _tokenize_subdomain_labels(
            ["api.example.com", "api.dev.example.com"], "example.com"
        )
        assert labels.count("api") == 1


# ---------------------------------------------------------------------------
# _fuzz_custom_subdomains
# ---------------------------------------------------------------------------
class TestFuzzCustomSubdomains:
    def test_includes_basic_environment_prefixes(self) -> None:
        out = _fuzz_custom_subdomains("example.com", merged_subdomains=[])
        assert "dev.example.com" in out
        assert "prod.example.com" in out
        # Domain root token is always used as a label.
        assert "dev-example.example.com" in out

    def test_uses_existing_subdomain_labels(self) -> None:
        out = _fuzz_custom_subdomains(
            "example.com", merged_subdomains=["api.example.com"]
        )
        assert "dev-api.example.com" in out
        assert "api-dev.example.com" in out
        assert "dev.api.example.com" in out

    def test_respects_max_items_cap(self) -> None:
        out = _fuzz_custom_subdomains(
            "example.com",
            merged_subdomains=["api.example.com", "web.example.com"],
            max_items=5,
        )
        assert len(out) == 5

    def test_no_duplicates(self) -> None:
        out = _fuzz_custom_subdomains(
            "example.com", merged_subdomains=["api.example.com"]
        )
        assert len(out) == len(set(out))


# ---------------------------------------------------------------------------
# ReconPipelineResult.to_json
# ---------------------------------------------------------------------------
class TestReconPipelineResultSerialization:
    def _build_minimal_result(self) -> ReconPipelineResult:
        return ReconPipelineResult(
            domain="example.com",
            stage1=Stage1Result(
                active_subdomains=["api.example.com"],
                chaos_subdomains=["chaos.example.com"],
            ),
            stage2=Stage2Result(favicon_hash=12345, candidate_origin_ips=["1.2.3.4"]),
            stage3=Stage3Result(
                merged_subdomains=["api.example.com"],
                wildcard_ips=["6.6.6.6"],
            ),
            stage4=Stage4Result(bucket_candidates=["my-bucket"]),
            stage5=Stage5Result(live_hosts=["api.example.com"], wildcard_filtered_count=2),
            stage6=Stage6Result(
                exposed_assets=[
                    BucketExposure(
                        bucket="my-bucket",
                        status="EXPOSED",
                        http_status=200,
                        reason="listed",
                        discoverySource="Fuzzing",
                    ),
                    BucketExposure(
                        bucket="locked",
                        status="ACCESS_DENIED",
                        http_status=403,
                        reason="denied",
                        discoverySource="Fuzzing",
                    ),
                ],
                misses_and_errors=[
                    BucketExposure(
                        bucket="missing",
                        status="NOT_FOUND",
                        http_status=404,
                        reason="404",
                        discoverySource="Fuzzing",
                    ),
                ],
            ),
            stage7=Stage7Result(buckets_analyzed=1, buckets_with_sensitive_files=1),
            execution_metrics={"stage_1": 1.0, "total_runtime": 3.4},
        )

    def test_to_json_round_trips(self) -> None:
        result = self._build_minimal_result()
        report = json.loads(result.to_json())
        assert report["target_domain"] == "example.com"
        assert report["valid_subdomains"] == ["api.example.com"]
        assert report["wildcard_ips"] == ["6.6.6.6"]
        assert report["origin_ips"] == ["1.2.3.4"]
        assert report["favicon_hash"] == 12345
        assert len(report["exposed_assets"]) == 2
        assert len(report["misses_and_errors"]) == 1

    def test_stage_summaries_counts_match(self) -> None:
        report = json.loads(self._build_minimal_result().to_json())
        s = report["stage_summaries"]
        assert s["stage1_dns_enumeration"] == 1
        assert s["stage1_chaos_subdomains"] == 1
        assert s["stage2_origin_ips"] == 1
        assert s["stage6_buckets_probed"] == 3
        assert s["stage6_exposed"] == 1
        assert s["stage6_access_denied"] == 1
        assert s["stage6_not_found"] == 1
        assert s["stage7_buckets_analyzed"] == 1
        assert s["stage7_sensitive_found"] == 1


# ---------------------------------------------------------------------------
# Async helpers — emit_progress + executive summary fallback + wayback +
# resolver helpers
# ---------------------------------------------------------------------------
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from src.recon.recon_pipeline import (
    ResolvedHost,
    _emit_progress,
    _emit_progress_payload,
    _query_wayback_subdomains,
    _resolve_bulk_fast,
    _resolve_one_host_robust,
    generate_executive_summary,
)


class TestEmitProgress:
    @pytest.mark.asyncio
    async def test_no_callback_is_safe(self) -> None:
        # Should not raise.
        await _emit_progress(None, "hello")
        await _emit_progress_payload(None, {"x": 1})

    @pytest.mark.asyncio
    async def test_invokes_callback_with_log_envelope(self) -> None:
        cb = AsyncMock()
        await _emit_progress(cb, "hello")
        cb.assert_awaited_once_with({"type": "log", "message": "hello"})

    @pytest.mark.asyncio
    async def test_payload_passthrough(self) -> None:
        cb = AsyncMock()
        await _emit_progress_payload(cb, {"type": "stage3_source_counts", "x": 1})
        cb.assert_awaited_once_with({"type": "stage3_source_counts", "x": 1})


@asynccontextmanager
async def _fake_async_client_ctx(client_obj):
    yield client_obj


def _wayback_resp(status_code: int, json_data=None):
    r = MagicMock()
    r.status_code = status_code
    r.json.return_value = json_data
    return r


class TestQueryWaybackSubdomains:
    @pytest.mark.asyncio
    async def test_happy_path_filters_to_target(self) -> None:
        data = [
            ["original"],  # header row (skipped)
            ["https://api.example.com/foo"],
            ["http://www.example.com/bar"],
            ["https://attacker.example.com.evil.org/"],  # out of scope
            ["junk"],  # no host
            [],  # empty row
        ]
        fake_client = MagicMock()
        fake_client.get = AsyncMock(return_value=_wayback_resp(200, data))
        with patch(
            "src.recon.recon_pipeline.httpx.AsyncClient",
            return_value=_fake_async_client_ctx(fake_client),
        ):
            out = await _query_wayback_subdomains("example.com")
        assert "api.example.com" in out
        assert "www.example.com" in out
        assert all(h.endswith("example.com") or h == "example.com" for h in out)

    @pytest.mark.asyncio
    async def test_non_200_returns_empty(self) -> None:
        fake_client = MagicMock()
        fake_client.get = AsyncMock(return_value=_wayback_resp(500))
        with patch(
            "src.recon.recon_pipeline.httpx.AsyncClient",
            return_value=_fake_async_client_ctx(fake_client),
        ):
            assert await _query_wayback_subdomains("example.com") == []

    @pytest.mark.asyncio
    async def test_non_list_json_returns_empty(self) -> None:
        fake_client = MagicMock()
        fake_client.get = AsyncMock(return_value=_wayback_resp(200, {"unexpected": True}))
        with patch(
            "src.recon.recon_pipeline.httpx.AsyncClient",
            return_value=_fake_async_client_ctx(fake_client),
        ):
            assert await _query_wayback_subdomains("example.com") == []

    @pytest.mark.asyncio
    async def test_timeout_returns_empty(self) -> None:
        fake_client = MagicMock()
        fake_client.get = AsyncMock(side_effect=httpx.TimeoutException("slow"))
        with patch(
            "src.recon.recon_pipeline.httpx.AsyncClient",
            return_value=_fake_async_client_ctx(fake_client),
        ):
            assert await _query_wayback_subdomains("example.com") == []

    @pytest.mark.asyncio
    async def test_generic_exception_returns_empty(self) -> None:
        fake_client = MagicMock()
        fake_client.get = AsyncMock(side_effect=RuntimeError("boom"))
        with patch(
            "src.recon.recon_pipeline.httpx.AsyncClient",
            return_value=_fake_async_client_ctx(fake_client),
        ):
            assert await _query_wayback_subdomains("example.com") == []


class TestResolveOneHostRobust:
    @pytest.mark.asyncio
    async def test_live_host_with_a_record(self) -> None:
        from src.recon.dns_config import RateLimiter

        async def fake_retry(_resolver, _name, qtype, **_kw):
            if qtype == "A":
                return [SimpleNamespace(host="9.9.9.9")]
            return None

        with patch(
            "src.recon.recon_pipeline.resolve_with_retry", side_effect=fake_retry
        ):
            out = await _resolve_one_host_robust(
                None, "api.example.com", RateLimiter(queries_per_second=1000.0), frozenset()
            )
        assert isinstance(out, ResolvedHost)
        assert out.host == "api.example.com"
        assert out.ip_addresses == ["9.9.9.9"]
        assert out.is_live is True
        assert out.is_wildcard is False

    @pytest.mark.asyncio
    async def test_wildcard_ip_marks_host_dead(self) -> None:
        from src.recon.dns_config import RateLimiter

        async def fake_retry(_r, _n, qtype, **_kw):
            return [SimpleNamespace(host="1.1.1.1")] if qtype == "A" else None

        with patch(
            "src.recon.recon_pipeline.resolve_with_retry", side_effect=fake_retry
        ):
            out = await _resolve_one_host_robust(
                None, "x.example.com",
                RateLimiter(queries_per_second=1000.0),
                frozenset({"1.1.1.1"}),
            )
        assert out.is_wildcard is True
        assert out.is_live is False

    @pytest.mark.asyncio
    async def test_cname_extraction_to_bucket(self) -> None:
        from src.recon.dns_config import RateLimiter

        async def fake_retry(_r, _n, qtype, **_kw):
            if qtype == "CNAME":
                return SimpleNamespace(cname="my-bucket.s3.amazonaws.com.")
            return None

        with patch(
            "src.recon.recon_pipeline.resolve_with_retry", side_effect=fake_retry
        ):
            out = await _resolve_one_host_robust(
                None, "host.example.com",
                RateLimiter(queries_per_second=1000.0),
                frozenset(),
            )
        assert out.cname_target == "my-bucket.s3.amazonaws.com"
        assert out.aws_s3_cname_match is True
        assert out.bucket_from_cname == "my-bucket"
        assert out.is_live is True

    @pytest.mark.asyncio
    async def test_dead_host_no_records(self) -> None:
        from src.recon.dns_config import RateLimiter

        with patch(
            "src.recon.recon_pipeline.resolve_with_retry",
            new=AsyncMock(return_value=None),
        ):
            out = await _resolve_one_host_robust(
                None, "dead.example.com",
                RateLimiter(queries_per_second=1000.0),
                frozenset(),
            )
        assert out.is_live is False
        assert out.ip_addresses == []
        assert out.cname_target is None


class TestResolveBulkFast:
    @pytest.mark.asyncio
    async def test_calls_resolve_for_each_host(self) -> None:
        async def fake_one(_resolver, host, _lim, _wc):
            return ResolvedHost(host=host, ip_addresses=["1.2.3.4"], is_live=True)

        with patch(
            "src.recon.recon_pipeline._resolve_one_host_robust", side_effect=fake_one
        ), patch("src.recon.recon_pipeline.create_aiodns_resolver"):
            out = await _resolve_bulk_fast(["a.example.com", "b.example.com"])
        assert {r.host for r in out} == {"a.example.com", "b.example.com"}


class TestGenerateExecutiveSummary:
    @pytest.mark.asyncio
    async def test_returns_genai_text_when_available(self) -> None:
        result = ReconPipelineResult(
            domain="example.com",
            stage1=Stage1Result(),
            stage2=Stage2Result(),
            stage3=Stage3Result(),
            stage4=Stage4Result(),
            stage5=Stage5Result(),
            stage6=Stage6Result(),
            stage7=Stage7Result(),
        )
        with patch(
            "src.recon.recon_pipeline.asyncio.to_thread",
            new=AsyncMock(return_value="# Custom Summary"),
        ):
            md = await generate_executive_summary(result)
        assert md == "# Custom Summary"

    @pytest.mark.asyncio
    async def test_falls_back_to_static_markdown(self) -> None:
        result = ReconPipelineResult(
            domain="example.com",
            stage1=Stage1Result(active_subdomains=["api.example.com"]),
            stage2=Stage2Result(),
            stage3=Stage3Result(
                merged_subdomains=["api.example.com"],
                permutation_candidates_generated=10,
            ),
            stage4=Stage4Result(),
            stage5=Stage5Result(),
            stage6=Stage6Result(
                exposed_assets=[
                    BucketExposure(
                        bucket="b",
                        status="EXPOSED",
                        http_status=200,
                        reason="ok",
                        discoverySource="Fuzzing",
                    )
                ]
            ),
            stage7=Stage7Result(buckets_analyzed=1, buckets_with_sensitive_files=1),
        )
        with patch(
            "src.recon.recon_pipeline.asyncio.to_thread",
            new=AsyncMock(return_value=None),
        ):
            md = await generate_executive_summary(result)
        assert "# Executive Summary" in md
        assert "example.com" in md
        assert "Exposed buckets: 1" in md
        assert "Stage 7 analyzed 1" in md
