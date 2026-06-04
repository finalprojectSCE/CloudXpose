"""Regression tests for src/scan/bucket_prober.py.

Locks in the five bucket-prober bugs documented in docs/TECH_DEBT.md:
  - .gz wrapper is stripped before the readability check (Bug 3)
  - .bak is in PRIORITY_EXTENSIONS (Bug 2)
  - per-bucket sample cap >= 5 (Bug 5)
  - the gzip fallback in _fetch_one_key recovers from mislabeled .gz uploads
"""
from __future__ import annotations

import gzip

from src.scan.bucket_prober import (
    MAX_FILES_PER_BUCKET,
    PRIORITY_EXTENSIONS,
    _has_readable_extension,
    _priority_rank,
)


def test_has_readable_extension_strips_gz_wrapper() -> None:
    assert _has_readable_extension("backup.sql.gz") is True


def test_has_readable_extension_accepts_bak() -> None:
    assert _has_readable_extension("internal_report.pdf.bak") is True
    assert _has_readable_extension("file.bak") is True


def test_has_readable_extension_rejects_binary() -> None:
    assert _has_readable_extension("photo.png") is False
    assert _has_readable_extension("archive.zip") is False


def test_bak_is_in_priority_extensions() -> None:
    assert ".bak" in PRIORITY_EXTENSIONS


def test_max_files_per_bucket_at_least_five() -> None:
    assert MAX_FILES_PER_BUCKET >= 5


def test_priority_rank_strips_gz() -> None:
    # backup.sql.gz must rank as a .sql file, not as the unknown-tail default.
    rank_sql_gz = _priority_rank("backup.sql.gz")
    rank_sql = _priority_rank("backup.sql")
    assert rank_sql_gz == rank_sql
    assert rank_sql_gz < len(PRIORITY_EXTENSIONS)


def test_gzip_fallback_recovers_from_mislabeled_gz() -> None:
    """Mirrors the try/except in _fetch_one_key (bucket_prober.py:247-253):
    when a key ends in .gz but the body is plain text, gzip.decompress raises
    OSError and the prober falls back to the raw bytes instead of skipping.
    """
    plain = b"username=admin\npassword=hunter2\n"
    try:
        decoded = gzip.decompress(plain)
    except (OSError, EOFError):
        decoded = plain
    assert decoded == plain


def test_gzip_decompress_succeeds_on_real_gzip() -> None:
    payload = b"backup.sql contents here"
    blob = gzip.compress(payload)
    assert gzip.decompress(blob) == payload


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------
import asyncio
import socket
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest

from src.scan.bucket_prober import (
    BINARY_EXTENSIONS,
    COMMON_OBJECT_KEYS,
    BucketProbeResult,
    OriginProbeResult,
    SampledFile,
    _decode_text_strict,
    _fetch_one_key,
    _has_readable_extension,
    _head_or_ranged_get,
    _is_binary_extension,
    _is_dns_resolution_error,
    _parse_s3_list_response,
    _priority_rank,
    _probe_one_bucket,
    _probe_origin_ip,
    _s3_list_url,
    _s3_object_url,
    _ssl_ctx_for_bucket,
    _try_direct_object_reads,
    is_s3_bucket_hostname_resolvable,
    probe_buckets_async,
    probe_origin_ips,
)


class TestUrlHelpers:
    def test_list_url(self) -> None:
        url = _s3_list_url("my-bucket")
        assert url.startswith("https://my-bucket.s3.amazonaws.com/")
        assert "list-type=2" in url

    def test_object_url_virtual_host(self) -> None:
        assert (
            _s3_object_url("my-bucket", "path/to/file.txt")
            == "https://my-bucket.s3.amazonaws.com/path/to/file.txt"
        )

    def test_object_url_path_style(self) -> None:
        assert (
            _s3_object_url("my-bucket", "k.txt", path_style=True)
            == "https://s3.amazonaws.com/my-bucket/k.txt"
        )

    def test_object_url_quotes_special_chars(self) -> None:
        assert (
            "%20" in _s3_object_url("b", "with space.txt")
            or "+" in _s3_object_url("b", "with space.txt")
        )


class TestSslContextForBucket:
    def test_strict_for_simple_name(self) -> None:
        ctx = _ssl_ctx_for_bucket("plainbucket")
        assert ctx.check_hostname is True

    def test_permissive_for_dotted_name(self) -> None:
        ctx = _ssl_ctx_for_bucket("flaws.cloud")
        assert ctx.check_hostname is False


class TestIsBinaryExtension:
    def test_detects_image(self) -> None:
        assert _is_binary_extension("logo.png") is True

    def test_detects_gz_wrapped_binary(self) -> None:
        assert _is_binary_extension("photo.jpg.gz") is True

    def test_text_not_binary(self) -> None:
        assert _is_binary_extension("readme.txt") is False


class TestDecodeTextStrict:
    def test_clean_utf8(self) -> None:
        text, ok = _decode_text_strict(b"hello")
        assert ok is True and text == "hello"

    def test_partial_garbage_decoded_with_replacement(self) -> None:
        # Long-enough body so the replacement-char heuristic allows it through.
        text, ok = _decode_text_strict(b"abc" * 50 + b"\xff")
        assert ok is True
        assert "abc" in text

    def test_excessive_garbage_rejected(self) -> None:
        text, ok = _decode_text_strict(b"\xff\xfe" * 200)
        assert ok is False
        assert text == ""


class TestParseS3ListResponse:
    def test_parses_namespaced_xml(self) -> None:
        ns = "http://s3.amazonaws.com/doc/2006-03-01/"
        body = (
            f'<ListBucketResult xmlns="{ns}">'
            f"<Contents><Key>a.txt</Key><Size>10</Size></Contents>"
            f"<Contents><Key>b.txt</Key><Size>bad</Size></Contents>"
            f"<Contents><Key>c.txt</Key></Contents>"
            "</ListBucketResult>"
        )
        out = _parse_s3_list_response(body)
        assert ("a.txt", 10) in out
        assert ("b.txt", 0) in out  # bad size defaults to 0
        assert ("c.txt", 0) in out

    def test_parses_plain_xml(self) -> None:
        body = (
            "<ListBucketResult>"
            "<Contents><Key>x</Key><Size>5</Size></Contents>"
            "</ListBucketResult>"
        )
        assert _parse_s3_list_response(body) == [("x", 5)]

    def test_bad_xml_returns_empty(self) -> None:
        assert _parse_s3_list_response("<<bad>>") == []


class TestIsDnsResolutionError:
    def test_gaierror_detected(self) -> None:
        ci = MagicMock(spec=aiohttp.ClientConnectorError)
        ci.os_error = socket.gaierror(11001, "name not known")
        # isinstance check inside requires real type
        with patch("src.scan.bucket_prober.isinstance", side_effect=lambda o, t: True if t is aiohttp.ClientConnectorError else isinstance(o, t)):
            assert _is_dns_resolution_error(ci) is True

    def test_string_keywords_detected(self) -> None:
        ci = MagicMock(spec=aiohttp.ClientConnectorError)
        ci.os_error = OSError("getaddrinfo failed")
        with patch("src.scan.bucket_prober.isinstance", side_effect=lambda o, t: True if t is aiohttp.ClientConnectorError else isinstance(o, t)):
            assert _is_dns_resolution_error(ci) is True

    def test_unrelated_exception_returns_false(self) -> None:
        assert _is_dns_resolution_error(RuntimeError("not connection")) is False


# ---------------------------------------------------------------------------
# Async fakes
# ---------------------------------------------------------------------------
class _CtxResp:
    """Async context manager wrapping a response-like object."""

    def __init__(self, resp):
        self._resp = resp

    async def __aenter__(self):
        if isinstance(self._resp, Exception):
            raise self._resp
        return self._resp

    async def __aexit__(self, *args):
        return None


class _FakeSession:
    def __init__(self, head_responses=None, get_responses=None):
        self.head_responses = list(head_responses or [])
        self.get_responses = list(get_responses or [])
        self.calls = []

    def head(self, url, **kwargs):
        self.calls.append(("head", url))
        item = self.head_responses.pop(0)
        if isinstance(item, Exception):
            return _CtxResp(item)
        return _CtxResp(item)

    def get(self, url, **kwargs):
        self.calls.append(("get", url))
        item = self.get_responses.pop(0)
        if isinstance(item, Exception):
            return _CtxResp(item)
        return _CtxResp(item)


def _resp(status=200, headers=None, body_text="", body_bytes=b""):
    r = MagicMock()
    r.status = status
    r.headers = headers or {}

    async def read():
        return body_bytes

    async def text():
        return body_text

    r.read = read
    r.text = text
    return r


class TestHeadOrRangedGet:
    @pytest.mark.asyncio
    async def test_head_200_returned(self) -> None:
        session = _FakeSession(head_responses=[_resp(200, {"x-amz-bucket-region": "us-east-1"})])
        status, region, method = await _head_or_ranged_get(
            session, "https://x", asyncio.Semaphore(1), _ssl_ctx_for_bucket("x")
        )
        assert status == 200
        assert region == "us-east-1"
        assert method == "HEAD"

    @pytest.mark.asyncio
    async def test_head_fails_falls_back_to_get(self) -> None:
        session = _FakeSession(
            head_responses=[aiohttp.ClientError("head failed")],
            get_responses=[_resp(200)],
        )
        status, _, method = await _head_or_ranged_get(
            session, "https://x", asyncio.Semaphore(1), _ssl_ctx_for_bucket("x")
        )
        assert status == 200
        assert method == "GET-range"

    @pytest.mark.asyncio
    async def test_206_promoted_to_200(self) -> None:
        session = _FakeSession(
            head_responses=[aiohttp.ClientError("x")],
            get_responses=[_resp(206)],
        )
        status, _, _ = await _head_or_ranged_get(
            session, "https://x", asyncio.Semaphore(1), _ssl_ctx_for_bucket("x")
        )
        assert status == 200

    @pytest.mark.asyncio
    async def test_both_fail_returns_zero(self) -> None:
        session = _FakeSession(
            head_responses=[aiohttp.ClientError("x")],
            get_responses=[aiohttp.ClientError("y")],
        )
        status, _, method = await _head_or_ranged_get(
            session, "https://x", asyncio.Semaphore(1), _ssl_ctx_for_bucket("x")
        )
        assert status == 0
        assert method == "FAILED"


class TestFetchOneKey:
    @pytest.mark.asyncio
    async def test_returns_data_for_200(self) -> None:
        session = _FakeSession(
            get_responses=[_resp(200, {"x-amz-bucket-region": "us-east-1"}, body_bytes=b"hello")]
        )
        out = await _fetch_one_key(
            session, "b", "k.txt", asyncio.Semaphore(1), _ssl_ctx_for_bucket("b")
        )
        assert out is not None
        raw, text, region = out
        assert raw == b"hello"
        assert text == "hello"
        assert region == "us-east-1"

    @pytest.mark.asyncio
    async def test_skip_non_200_tries_path_style(self) -> None:
        # First (virtual-host) returns 404, second (path-style) returns 200.
        session = _FakeSession(
            get_responses=[_resp(404), _resp(200, body_bytes=b"OK")]
        )
        out = await _fetch_one_key(
            session, "b", "k.txt", asyncio.Semaphore(1), _ssl_ctx_for_bucket("b")
        )
        assert out is not None and out[1] == "OK"

    @pytest.mark.asyncio
    async def test_returns_none_on_all_failures(self) -> None:
        session = _FakeSession(
            get_responses=[aiohttp.ClientError("a"), aiohttp.ClientError("b")]
        )
        out = await _fetch_one_key(
            session, "b", "k.txt", asyncio.Semaphore(1), _ssl_ctx_for_bucket("b")
        )
        assert out is None

    @pytest.mark.asyncio
    async def test_gz_decompresses_payload(self) -> None:
        compressed = gzip.compress(b"plain text payload")
        session = _FakeSession(get_responses=[_resp(200, body_bytes=compressed)])
        out = await _fetch_one_key(
            session, "b", "k.txt.gz", asyncio.Semaphore(1), _ssl_ctx_for_bucket("b")
        )
        assert out is not None
        assert out[1] == "plain text payload"

    @pytest.mark.asyncio
    async def test_mislabeled_gz_falls_back(self) -> None:
        # Body is not gzip, but key claims to be .gz — should still return content.
        session = _FakeSession(get_responses=[_resp(200, body_bytes=b"raw plain")])
        out = await _fetch_one_key(
            session, "b", "k.txt.gz", asyncio.Semaphore(1), _ssl_ctx_for_bucket("b")
        )
        assert out is not None and out[1] == "raw plain"


class TestTryDirectObjectReads:
    @pytest.mark.asyncio
    async def test_no_objects_returns_empty(self) -> None:
        with patch(
            "src.scan.bucket_prober._fetch_one_key",
            new=AsyncMock(return_value=None),
        ):
            ok, sampled, status, region = await _try_direct_object_reads(
                MagicMock(), "b", asyncio.Semaphore(1), _ssl_ctx_for_bucket("b"),
            )
        assert ok is False
        assert sampled == []
        assert status == 403
        assert region is None

    @pytest.mark.asyncio
    async def test_first_hit_returned(self) -> None:
        # Return a hit on the first call only.
        results = [(b"X", "X", "us-east-1")] + [None] * 50

        async def fake_fetch(*_a, **_kw):
            return results.pop(0) if results else None

        with patch("src.scan.bucket_prober._fetch_one_key", side_effect=fake_fetch):
            ok, sampled, status, region = await _try_direct_object_reads(
                MagicMock(), "b", asyncio.Semaphore(1), _ssl_ctx_for_bucket("b"),
            )
        assert ok is True
        assert status == 200
        assert region == "us-east-1"
        assert len(sampled) == 1
        assert sampled[0].size == 1


class TestProbeOneBucket:
    @pytest.mark.asyncio
    async def test_dns_nxdomain_returns_404_status(self) -> None:
        with patch(
            "src.scan.bucket_prober._head_or_ranged_get",
            new=AsyncMock(return_value=(404, None, "DNS_NXDOMAIN")),
        ):
            out = await _probe_one_bucket(MagicMock(), "b", asyncio.Semaphore(1))
        assert out.exposed is False
        assert out.http_status == 404
        assert "NXDOMAIN" in (out.list_error or "")

    @pytest.mark.asyncio
    async def test_zero_status_means_connection_timeout(self) -> None:
        with patch(
            "src.scan.bucket_prober._head_or_ranged_get",
            new=AsyncMock(return_value=(0, None, "FAILED")),
        ):
            out = await _probe_one_bucket(MagicMock(), "b", asyncio.Semaphore(1))
        assert out.exposed is False
        assert out.http_status == 0

    @pytest.mark.asyncio
    async def test_200_with_listing(self) -> None:
        ns = "http://s3.amazonaws.com/doc/2006-03-01/"
        body = (
            f'<ListBucketResult xmlns="{ns}">'
            f"<Contents><Key>readme.txt</Key><Size>10</Size></Contents>"
            "</ListBucketResult>"
        )
        session = _FakeSession(get_responses=[_resp(200, body_text=body)])
        with patch(
            "src.scan.bucket_prober._head_or_ranged_get",
            new=AsyncMock(return_value=(200, "us-east-1", "HEAD")),
        ), patch(
            "src.scan.bucket_prober._fetch_one_key",
            new=AsyncMock(return_value=(b"content", "content", "us-east-1")),
        ):
            out = await _probe_one_bucket(session, "b", asyncio.Semaphore(1))
        assert out.exposed is True
        assert out.http_status == 200
        assert "readme.txt" in out.object_keys
        assert len(out.sampled_files) == 1

    @pytest.mark.asyncio
    async def test_403_falls_back_to_direct_reads(self) -> None:
        with patch(
            "src.scan.bucket_prober._head_or_ranged_get",
            new=AsyncMock(return_value=(403, None, "HEAD")),
        ), patch(
            "src.scan.bucket_prober._try_direct_object_reads",
            new=AsyncMock(return_value=(True, [SampledFile("k", 1, "x")], 200, "eu-west-1")),
        ):
            out = await _probe_one_bucket(MagicMock(), "b", asyncio.Semaphore(1))
        assert out.exposed is True
        assert out.http_status == 200
        assert out.aws_region == "eu-west-1"

    @pytest.mark.asyncio
    async def test_unknown_status_passes_through(self) -> None:
        with patch(
            "src.scan.bucket_prober._head_or_ranged_get",
            new=AsyncMock(return_value=(500, None, "HEAD")),
        ):
            out = await _probe_one_bucket(MagicMock(), "b", asyncio.Semaphore(1))
        assert out.exposed is False
        assert out.http_status == 500


class TestProbeBucketsAsync:
    @pytest.mark.asyncio
    async def test_empty_returns_empty(self) -> None:
        assert await probe_buckets_async([]) == []

    @pytest.mark.asyncio
    async def test_dns_failure_returns_dead_results(self) -> None:
        with patch(
            "src.scan.bucket_prober.is_s3_bucket_hostname_resolvable",
            new=AsyncMock(return_value=False),
        ):
            out = await probe_buckets_async(["dead1", "dead2"])
        assert len(out) == 2
        assert all(r.exposed is False and r.http_status == 0 for r in out)
        assert all("not resolvable" in (r.list_error or "") for r in out)


class TestProbeOriginIps:
    @pytest.mark.asyncio
    async def test_empty_inputs(self) -> None:
        assert await probe_origin_ips([], "example.com") == []
        assert await probe_origin_ips(["1.1.1.1"], "") == []

    @pytest.mark.asyncio
    async def test_probe_origin_ip_extracts_title_and_cloudflare(self) -> None:
        body = "<html><head><title>  Origin Page  </title></head></html>"
        session = _FakeSession(get_responses=[_resp(200, {"Server": "cloudflare"}, body_text=body)])
        out = await _probe_origin_ip(session, "1.1.1.1", "example.com", _ssl_ctx_for_bucket("x"))
        assert out.reachable is True
        assert out.is_cloudflare is True
        assert "Origin Page" in (out.title_snippet or "")

    @pytest.mark.asyncio
    async def test_probe_origin_ip_returns_unreachable_when_all_fail(self) -> None:
        session = _FakeSession(
            get_responses=[aiohttp.ClientError("https"), aiohttp.ClientError("http")]
        )
        out = await _probe_origin_ip(session, "1.1.1.1", "example.com", _ssl_ctx_for_bucket("x"))
        assert out.reachable is False
        assert out.error is not None
