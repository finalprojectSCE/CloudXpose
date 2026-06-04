import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  isLikelyDomain,
  extractDomainFromUrl,
  parseTargetInput,
  validateDomain,
  validateBucketName,
  validateTargetInput,
  providerUrl,
  calcRiskFromBuckets,
  mapExposureToBucket,
  pipelineToScanResult,
  fetchJson,
  executeScanFlow,
} from "../utils/helpers";
import type {
  DiscoveredBucket,
  PipelineBucketExposure,
  PipelineProbeResult,
  S3PipelineResponse,
} from "../types";

// ---------------------------------------------------------------------------
// isLikelyDomain
// ---------------------------------------------------------------------------
describe("isLikelyDomain", () => {
  it.each([
    ["example.com", true],
    ["foo.example.co.uk", true],
    ["https://example.com/path", true],
    ["company.io", true],
    ["bucket.dev", true],
    ["", false],
    ["singleword", false],
    ["one.toolongtldhere", false],
  ])("%s → %s", (input, expected) => {
    expect(isLikelyDomain(input)).toBe(expected);
  });

  it("accepts protocol-prefixed even when host is short", () => {
    expect(isLikelyDomain("http://localhost")).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// extractDomainFromUrl
// ---------------------------------------------------------------------------
describe("extractDomainFromUrl", () => {
  it("returns trimmed input when no scheme", () => {
    expect(extractDomainFromUrl("  example.com  ")).toBe("example.com");
  });

  it("returns hostname for https URL", () => {
    expect(extractDomainFromUrl("https://www.example.com/foo?bar=1")).toBe(
      "www.example.com"
    );
  });

  it("returns hostname for http URL", () => {
    expect(extractDomainFromUrl("http://example.com:8080/")).toBe("example.com");
  });

  it("falls back to raw input on invalid URL", () => {
    expect(extractDomainFromUrl("https://[broken")).toBe("https://[broken");
  });
});

// ---------------------------------------------------------------------------
// parseTargetInput
// ---------------------------------------------------------------------------
describe("parseTargetInput", () => {
  it("classifies a domain", () => {
    // URL.hostname lowercases the host, so the extracted domain is "example.com".
    expect(parseTargetInput("https://Example.com/foo")).toEqual({
      isDomain: true,
      domain: "example.com",
    });
  });

  it("classifies a single bucket name when not domain-like", () => {
    expect(parseTargetInput("MyBucket")).toEqual({
      isDomain: false,
      bucketNames: ["mybucket"],
    });
  });

  it("classifies comma-separated list as bucket names", () => {
    expect(parseTargetInput("a, B, c")).toEqual({
      isDomain: false,
      bucketNames: ["a", "b", "c"],
    });
  });

  it("trims empty entries from comma list", () => {
    expect(parseTargetInput("a, ,b,")).toEqual({
      isDomain: false,
      bucketNames: ["a", "b"],
    });
  });

  it("returns empty for blank input", () => {
    expect(parseTargetInput("   ")).toEqual({
      isDomain: false,
      bucketNames: [],
    });
  });
});

// ---------------------------------------------------------------------------
// validateDomain
// ---------------------------------------------------------------------------
describe("validateDomain", () => {
  it("accepts a clean FQDN", () => {
    expect(validateDomain("example.com")).toBeNull();
    expect(validateDomain("a.b.example.co.uk")).toBeNull();
  });

  it("strips http(s) scheme and port/path", () => {
    expect(validateDomain("https://example.com:8080/foo")).toBeNull();
  });

  it("rejects empty", () => {
    expect(validateDomain("   ")).toMatch(/empty/i);
  });

  it("rejects forbidden characters", () => {
    expect(validateDomain("foo;rm -rf.com")).toMatch(/forbidden/i);
    expect(validateDomain("foo<script>.com")).toMatch(/forbidden/i);
  });

  it("rejects malformed", () => {
    expect(validateDomain("not_a_domain")).toMatch(/Invalid/);
    expect(validateDomain(".example.com")).toMatch(/Invalid/);
  });

  it("rejects oversized input", () => {
    const huge = "a".repeat(254) + ".com";
    expect(validateDomain(huge)).toMatch(/exceeds/);
  });
});

// ---------------------------------------------------------------------------
// validateBucketName
// ---------------------------------------------------------------------------
describe("validateBucketName", () => {
  it("accepts a valid bucket name", () => {
    expect(validateBucketName("my-bucket")).toBeNull();
    expect(validateBucketName("a1.b2-c3")).toBeNull();
  });

  it("rejects too short", () => {
    expect(validateBucketName("ab")).toMatch(/3-63/);
  });

  it("rejects too long", () => {
    expect(validateBucketName("a".repeat(64))).toMatch(/3-63/);
  });

  it("rejects forbidden characters", () => {
    expect(validateBucketName("my bucket")).toMatch(/forbidden/i);
    expect(validateBucketName("foo$bar")).toMatch(/forbidden/i);
  });

  it("rejects invalid adjacent punctuation", () => {
    expect(validateBucketName("foo..bar")).toMatch(/adjacent/);
    expect(validateBucketName("foo-.bar")).toMatch(/adjacent/);
    expect(validateBucketName("foo.-bar")).toMatch(/adjacent/);
  });

  it("rejects IP-shaped names", () => {
    expect(validateBucketName("10.0.0.1")).toMatch(/IP address/);
  });

  it("rejects uppercase / starts with dash", () => {
    // The regex requires alphanumeric start/end; ALL UPPERCASE actually lowercases
    // first (so it's not the case rule); explicit check: starts with dash.
    expect(validateBucketName("-bucket")).toMatch(/lowercase|alphanumeric/);
  });

  it("rejects empty", () => {
    expect(validateBucketName("")).toMatch(/empty/);
  });
});

// ---------------------------------------------------------------------------
// validateTargetInput
// ---------------------------------------------------------------------------
describe("validateTargetInput", () => {
  it("rejects empty input", () => {
    expect(validateTargetInput("")).toMatch(/empty/);
  });

  it("routes domain-like input to validateDomain", () => {
    expect(validateTargetInput("example.com")).toBeNull();
    expect(validateTargetInput("bad domain!.com")).toMatch(/forbidden/i);
  });

  it("routes single token to validateBucketName", () => {
    expect(validateTargetInput("my-bucket")).toBeNull();
    expect(validateTargetInput("ab")).toMatch(/3-63/);
  });

  it("validates each entry in comma-separated list", () => {
    expect(validateTargetInput("alpha, beta-gamma")).toBeNull();
    expect(validateTargetInput("alpha, b a d")).toMatch(/Invalid bucket/);
  });

  it("rejects an empty comma list", () => {
    expect(validateTargetInput(",,,")).toMatch(/empty/);
  });

  it("rejects too many bucket names", () => {
    const many = Array.from({ length: 501 }, (_, i) => `bucket${i}`).join(",");
    expect(validateTargetInput(many)).toMatch(/max 500/);
  });
});

// ---------------------------------------------------------------------------
// providerUrl
// ---------------------------------------------------------------------------
describe("providerUrl", () => {
  it("returns AWS S3 URL by default", () => {
    expect(providerUrl("my-bucket", "AWS S3")).toBe("https://my-bucket.s3.amazonaws.com");
  });
  it("returns Azure Blob URL", () => {
    expect(providerUrl("my-bucket", "Azure Blob")).toBe(
      "https://my-bucket.blob.core.windows.net"
    );
  });
  it("returns GCP Storage URL", () => {
    expect(providerUrl("my-bucket", "GCP Storage")).toBe(
      "https://storage.googleapis.com/my-bucket"
    );
  });
});

// ---------------------------------------------------------------------------
// calcRiskFromBuckets
// ---------------------------------------------------------------------------
describe("calcRiskFromBuckets", () => {
  const mk = (overrides: Partial<DiscoveredBucket>): DiscoveredBucket => ({
    id: "x",
    name: "x",
    status: "BLIND",
    provider: "AWS S3",
    severity: "INFO",
    discoveryMethod: "Deterministic-OSINT",
    httpStatus: 0,
    timestamp: "",
    ...overrides,
  });

  it("returns 0 for empty list", () => {
    expect(calcRiskFromBuckets([])).toBe(0);
  });

  it("weights critical (35) + high (15) + exposed (5)", () => {
    const buckets = [
      mk({ status: "EXPOSED", severity: "CRITICAL" }), // 5 + 35
      mk({ status: "EXPOSED", severity: "HIGH" }), // 5 + 15
      mk({ status: "SECURE", severity: "LOW" }), // 0
    ];
    expect(calcRiskFromBuckets(buckets)).toBe(5 + 35 + 5 + 15);
  });

  it("clamps to 100", () => {
    const buckets = Array.from({ length: 10 }, () =>
      mk({ status: "EXPOSED", severity: "CRITICAL" })
    );
    expect(calcRiskFromBuckets(buckets)).toBe(100);
  });

  it("clamps to 0 (no negative ever possible — sanity)", () => {
    const buckets = [mk({ status: "BLIND", severity: "INFO" })];
    expect(calcRiskFromBuckets(buckets)).toBeGreaterThanOrEqual(0);
  });
});

// ---------------------------------------------------------------------------
// mapExposureToBucket
// ---------------------------------------------------------------------------
describe("mapExposureToBucket", () => {
  it("maps EXPOSED→HIGH severity, includes probe details", () => {
    const exposure: PipelineBucketExposure = {
      bucket: "b",
      status: "EXPOSED",
      http_status: 200,
      reason: "listed",
      discoverySource: "Fuzzing",
    };
    const probe: PipelineProbeResult = {
      name: "b",
      exposed: true,
      http_status: 200,
      list_error: "warn-ish",
      aws_region: "us-east-1",
      sampled_files: [{ key: "k", size: 1, content_preview: "" }],
    };
    const probeMap = new Map([["b", probe]]);
    const out = mapExposureToBucket(3, exposure, probeMap);
    expect(out.id).toBe("pipeline-3-b");
    expect(out.name).toBe("b");
    expect(out.status).toBe("EXPOSED");
    expect(out.severity).toBe("HIGH");
    expect(out.httpStatus).toBe(200);
    expect(out.findings).toBe("listed | warn-ish");
    expect(out.aws_region).toBe("us-east-1");
    expect(out.sampled_files).toHaveLength(1);
  });

  it("maps ACCESS_DENIED→SECURE/LOW", () => {
    const out = mapExposureToBucket(
      0,
      {
        bucket: "b",
        status: "ACCESS_DENIED",
        http_status: 403,
        reason: "AccessDenied",
        discoverySource: "Fuzzing",
      },
      new Map()
    );
    expect(out.status).toBe("SECURE");
    expect(out.severity).toBe("LOW");
    expect(out.httpStatus).toBe(403);
  });

  it("maps NOT_FOUND→BLIND/INFO", () => {
    const out = mapExposureToBucket(
      0,
      {
        bucket: "b",
        status: "NOT_FOUND",
        http_status: 404,
        reason: "not found",
        discoverySource: "Fuzzing",
      },
      new Map()
    );
    expect(out.status).toBe("BLIND");
    expect(out.severity).toBe("INFO");
  });

  it("uses exposure http_status when probe missing", () => {
    const out = mapExposureToBucket(
      1,
      {
        bucket: "b",
        status: "UNKNOWN",
        http_status: 500,
        reason: "boom",
        discoverySource: "JS-Scraping",
      },
      new Map()
    );
    expect(out.httpStatus).toBe(500);
    expect(out.discoverySource).toBe("JS-Scraping");
    expect(out.findings).toBe("boom");
  });
});

// ---------------------------------------------------------------------------
// pipelineToScanResult
// ---------------------------------------------------------------------------
describe("pipelineToScanResult", () => {
  const mkPipeline = (overrides: Partial<S3PipelineResponse> = {}): S3PipelineResponse =>
    ({
      domain: "example.com",
      stage1: { active_subdomains: ["a.example.com", "b.example.com"] },
      stage2: { favicon_hash: 123, candidate_origin_ips: ["1.2.3.4"] },
      stage3: { merged_subdomains: ["a.example.com", "b.example.com", "c.example.com"] },
      stage4: { bucket_candidates: ["bucket1", "bucket2"] },
      stage5: {
        resolved_hosts: [
          {
            host: "a.example.com",
            ip_addresses: ["1.1.1.1"],
            is_live: true,
            aws_s3_cname_match: false,
          },
          {
            host: "dead.example.com",
            ip_addresses: [],
            is_live: false,
            aws_s3_cname_match: false,
          },
          {
            host: "cname.example.com",
            ip_addresses: [],
            cname_target: "bucket1.s3.amazonaws.com",
            is_live: true,
            aws_s3_cname_match: true,
          },
        ],
      },
      stage6: {
        exposed_assets: [
          {
            bucket: "bucket1",
            status: "EXPOSED",
            http_status: 200,
            reason: "listed",
            discoverySource: "CNAME",
          },
        ],
        misses_and_errors: [
          {
            bucket: "bucket2",
            status: "NOT_FOUND",
            http_status: 404,
            reason: "not found",
            discoverySource: "Fuzzing",
          },
        ],
        probe_results: [
          {
            name: "bucket1",
            exposed: true,
            http_status: 200,
            aws_region: "us-east-1",
          },
        ],
      },
      stage7: {
        bucket_analyses: [],
        buckets_analyzed: 1,
        buckets_with_sensitive_files: 0,
      },
      execution_metrics: { stage_1: 0.5, total_runtime: 4.2 },
      ...overrides,
    } as S3PipelineResponse);

  it("transforms the full pipeline payload", () => {
    const result = pipelineToScanResult(mkPipeline());
    expect(result.domain).toBe("example.com");
    expect(result.subdomainsFound).toBe(3);
    expect(result.generatedBuckets).toBe(2);
    expect(result.buckets).toHaveLength(1);
    expect(result.buckets[0].name).toBe("bucket1");
    expect(result.buckets[0].aws_region).toBe("us-east-1");
    // Live hosts only.
    expect(result.reconRecords).toHaveLength(2);
    expect(result.reconRecords[0].recordType).toBe("IP");
    expect(result.reconRecords[1].recordType).toBe("CNAME");
    expect(result.reconRecords[1].provider).toBe("AWS");
    // Risk score must reflect 1 exposed HIGH (5 + 15 = 20).
    expect(result.riskScore).toBe(20);
    // AI analysis includes Stage 7 when buckets_analyzed > 0.
    expect(result.aiAnalysis).toMatch(/Stage 7/);
    // Misses preserved.
    expect(result.missesAndErrors).toHaveLength(1);
  });

  it("omits Stage 7 line when no buckets analyzed", () => {
    const result = pipelineToScanResult(
      mkPipeline({
        stage7: { bucket_analyses: [], buckets_analyzed: 0, buckets_with_sensitive_files: 0 },
      })
    );
    expect(result.aiAnalysis).not.toMatch(/Stage 7/);
  });

  it("handles missing/empty arrays defensively", () => {
    const slim = mkPipeline({
      stage5: { resolved_hosts: [] },
      stage6: {
        exposed_assets: [],
        misses_and_errors: [],
        probe_results: [],
      },
    } as any);
    const result = pipelineToScanResult(slim);
    expect(result.buckets).toEqual([]);
    expect(result.reconRecords).toEqual([]);
    expect(result.missesAndErrors).toEqual([]);
    expect(result.riskScore).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// fetchJson
// ---------------------------------------------------------------------------
describe("fetchJson", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn());
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("posts JSON body and returns parsed json", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ hello: "world" }),
    });
    const out = await fetchJson<{ hello: string }>("/foo", { a: 1 });
    expect(out).toEqual({ hello: "world" });
    const call = (globalThis.fetch as any).mock.calls[0];
    expect(call[0]).toContain("/foo");
    expect(call[1].method).toBe("POST");
    expect(JSON.parse(call[1].body)).toEqual({ a: 1 });
    expect(call[1].headers["Content-Type"]).toBe("application/json");
  });

  it("throws with response text when not ok", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: false,
      status: 500,
      text: async () => "boom message",
    });
    await expect(fetchJson("/foo", {})).rejects.toThrow("boom message");
  });

  it("throws with status-only fallback when text empty", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: false,
      status: 502,
      text: async () => "",
    });
    await expect(fetchJson("/foo", {})).rejects.toThrow(/502/);
  });
});

// ---------------------------------------------------------------------------
// executeScanFlow (bucket mode only — WS path is integration-territory)
// ---------------------------------------------------------------------------
describe("executeScanFlow (direct bucket mode)", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn());
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("hits /scan/probe-buckets and returns ScanResult", async () => {
    const probeResponse = {
      buckets: [
        {
          id: "p-0",
          name: "alpha",
          status: "EXPOSED" as const,
          provider: "AWS S3" as const,
          severity: "HIGH" as const,
          discoveryMethod: "Deterministic-OSINT" as const,
          httpStatus: 200,
          timestamp: "",
          has_sensitive_data: true,
        },
      ],
      riskScore: 42,
      management_summary: "ai summary text",
    };
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => probeResponse,
    });

    const addLog = vi.fn();
    const onProgress = vi.fn();
    const onRegisterCancel = vi.fn();
    const result = await executeScanFlow({
      targetInput: "alpha, beta",
      scanProfile: "full",
      scanProfileLabel: "Full",
      addLog,
      callbacks: { onProgress, onRegisterCancel },
    });

    expect(result.domain).toBe("alpha, beta");
    expect(result.riskScore).toBe(42);
    expect(result.aiAnalysis).toBe("ai summary text");
    expect(result.buckets).toHaveLength(1);
    expect(result.generatedBuckets).toBe(2);
    expect(addLog).toHaveBeenCalledWith("INFO", expect.stringContaining("Direct bucket probe"));
    expect(onProgress).toHaveBeenCalledWith(10, expect.any(String));
    expect(onProgress).toHaveBeenLastCalledWith(100, expect.any(String));
    expect(onRegisterCancel).toHaveBeenCalled();
  });

  it("falls back to default summary when management_summary missing", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({
        buckets: [],
        riskScore: 0,
      }),
    });
    const out = await executeScanFlow({
      targetInput: "alpha",
      scanProfile: "full",
      scanProfileLabel: "Full",
      addLog: vi.fn(),
    });
    expect(out.aiAnalysis).toMatch(/Direct bucket probe/);
  });

  it("propagates fetch errors", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: false,
      status: 400,
      text: async () => "bad request",
    });
    await expect(
      executeScanFlow({
        targetInput: "alpha",
        scanProfile: "full",
        scanProfileLabel: "Full",
        addLog: vi.fn(),
      })
    ).rejects.toThrow("bad request");
  });
});
