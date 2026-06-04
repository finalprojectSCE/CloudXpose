import type {
  DiscoveredBucket,
  LiveScanCallbacks,
  PipelineBucketExposure,
  PipelineProbeResult,
  ReconRecord,
  S3PipelineResponse,
  ScanProfile,
  ScanResult,
  WsScanHit,
} from "../types";

const KNOWN_TLDS = new Set([
  "com",
  "org",
  "net",
  "io",
  "edu",
  "gov",
  "co",
  "uk",
  "eu",
  "dev",
  "app",
  "cloud",
  "info",
  "biz",
]);

export const API_BASE = (import.meta as any).env?.VITE_API_BASE || "http://127.0.0.1:8010";
export const WS_BASE = API_BASE.replace(/^http/i, "ws");

export const pipelineToScanResult = (pipeline: S3PipelineResponse): ScanResult => {
  const probeMap = new Map<string, PipelineProbeResult>(
    (pipeline.stage6.probe_results || []).map((p) => [p.name, p])
  );
  const buckets = (pipeline.stage6.exposed_assets || []).map((item, idx) =>
    mapExposureToBucket(idx, item, probeMap)
  );
  const riskScore = calcRiskFromBuckets(buckets);

  const reconRecords: ReconRecord[] = (pipeline.stage5.resolved_hosts || [])
    .filter((h) => h.is_live)
    .map((h) => {
      const hasCname = !!h.cname_target;
      const hasA = (h.ip_addresses || []).length > 0;
      return {
        subdomain: h.host,
        provider: h.aws_s3_cname_match ? "AWS" : "Unknown",
        cname_target: h.cname_target || null,
        ip_addresses: h.ip_addresses || [],
        recordType: hasCname ? "CNAME" : hasA ? "IP" : "UNKNOWN",
        value: hasCname ? (h.cname_target || "—") : hasA ? h.ip_addresses[0] : "—",
      };
    });

  const s7 = pipeline.stage7;
  const aiLines = [
    `Stage 1 (Active DNS): ${pipeline.stage1.active_subdomains.length} subdomains.`,
    `Stage 2 (Favicon → Origin IPs): ${(pipeline.stage2.candidate_origin_ips || []).length} candidate IPs.`,
    `Stage 3 (Passive DNS): ${pipeline.stage3.merged_subdomains.length} merged results.`,
    `Stage 4 (Fuzzing): ${pipeline.stage4.bucket_candidates.length} deterministic bucket candidates.`,
    `Stage 5 (Resolution/CNAME): ${reconRecords.length} live hosts.`,
    `Stage 6 (S3 Probing): ${(pipeline.stage6.exposed_assets || []).length} actionable findings.`,
  ];
  if (s7 && s7.buckets_analyzed > 0) {
    aiLines.push(
      `Stage 7 (Hybrid Risk): ${s7.buckets_analyzed} exposed bucket(s) analyzed, ${s7.buckets_with_sensitive_files} with sensitive files.`
    );
  }
  const aiAnalysis = aiLines.join("\n");

  return {
    domain: pipeline.domain,
    subdomainsFound: pipeline.stage3.merged_subdomains.length,
    riskScore,
    aiAnalysis,
    generatedBuckets: pipeline.stage4.bucket_candidates.length,
    generationSource: "deterministic",
    generationModel: "redteam-7-stage-pipeline-v1",
    buckets,
    reconRecords,
    executionMetrics: pipeline.execution_metrics,
    missesAndErrors: pipeline.stage6.misses_and_errors || [],
    executiveSummaryMarkdown: pipeline.stage7?.executive_summary_markdown || "",
  };
};

export function isLikelyDomain(s: string): boolean {
  const t = s.trim().toLowerCase();
  if (!t) return false;
  if (/^https?:\/\//i.test(t) || t.includes("://")) return true;
  const parts = t.split(".");
  if (parts.length < 2) return false;
  const last = parts[parts.length - 1].toLowerCase();
  return KNOWN_TLDS.has(last) || (last.length >= 2 && last.length <= 4);
}

export function extractDomainFromUrl(input: string): string {
  const t = input.trim();
  try {
    if (!/^https?:\/\//i.test(t)) return t;
    const u = new URL(t);
    return u.hostname;
  } catch {
    return t;
  }
}

export function parseTargetInput(input: string): {
  isDomain: boolean;
  domain?: string;
  bucketNames?: string[];
} {
  const raw = input.trim();
  if (!raw) return { isDomain: false, bucketNames: [] };
  if (raw.includes(",")) {
    const names = raw
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    return { isDomain: false, bucketNames: names };
  }
  const single = raw.toLowerCase();
  if (isLikelyDomain(single)) {
    return { isDomain: true, domain: extractDomainFromUrl(raw) };
  }
  return { isDomain: false, bucketNames: [single] };
}

// ── Client-side input validation ───────────────────────────────────────
// Mirrors backend/src/validation.py so invalid payloads are blocked at
// the UI, not only at the API boundary.  The two sides MUST stay in sync.

const FQDN_RE =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*\.[a-z]{2,63}$/i;
const BUCKET_RE = /^[a-z0-9](?:[a-z0-9.\-]{1,61}[a-z0-9])$/;
const BUCKET_IP_RE = /^\d+\.\d+\.\d+\.\d+$/;
const FORBIDDEN_CHARS = /[${}[\]<>|\\"'`;*&!()\t\n\r ]/;

const MAX_FQDN_LENGTH = 253;
const MAX_BUCKET_LENGTH = 63;

export function validateDomain(raw: string): string | null {
  const v = raw.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
  if (!v) return "Target cannot be empty.";
  if (v.length > MAX_FQDN_LENGTH) return `Domain exceeds ${MAX_FQDN_LENGTH} characters.`;
  if (FORBIDDEN_CHARS.test(v)) return "Domain contains forbidden characters.";
  if (!FQDN_RE.test(v)) return "Invalid target format. Please enter a valid domain (e.g. company.com).";
  return null;
}

export function validateBucketName(raw: string): string | null {
  const v = raw.trim().toLowerCase();
  if (!v) return "Bucket name cannot be empty.";
  if (v.length < 3 || v.length > MAX_BUCKET_LENGTH)
    return `Bucket name must be 3-${MAX_BUCKET_LENGTH} characters.`;
  if (FORBIDDEN_CHARS.test(v)) return "Bucket name contains forbidden characters.";
  if (v.includes("..") || v.includes(".-") || v.includes("-."))
    return "Bucket name has invalid adjacent punctuation.";
  if (BUCKET_IP_RE.test(v)) return "Bucket name cannot be an IP address.";
  if (!BUCKET_RE.test(v))
    return "Bucket name must be lowercase letters, digits, '.' or '-' and start/end with an alphanumeric.";
  return null;
}

/**
 * Validate the ScanForm target input.  Accepts either a single FQDN, a
 * single bucket name, or a comma-separated list of bucket names.
 * Returns ``null`` when the input is valid.
 */
export function validateTargetInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed)
    return "Target cannot be empty. Enter a domain or bucket name.";
  if (trimmed.includes(",")) {
    const names = trimmed
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (names.length === 0) return "Bucket list cannot be empty.";
    if (names.length > 500) return "Too many bucket names (max 500).";
    for (const n of names) {
      const err = validateBucketName(n);
      if (err) return `Invalid bucket "${n.slice(0, 40)}": ${err}`;
    }
    return null;
  }
  if (isLikelyDomain(trimmed.toLowerCase())) return validateDomain(trimmed);
  return validateBucketName(trimmed);
}

export async function fetchJson<T>(path: string, body: any, signal?: AbortSignal): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `Request failed: ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export const providerUrl = (name: string, provider: DiscoveredBucket["provider"]): string => {
  if (provider === "Azure Blob") return `https://${name}.blob.core.windows.net`;
  if (provider === "GCP Storage") return `https://storage.googleapis.com/${name}`;
  return `https://${name}.s3.amazonaws.com`;
};

export const calcRiskFromBuckets = (buckets: DiscoveredBucket[]): number => {
  const critical = buckets.filter((b) => b.severity === "CRITICAL").length;
  const high = buckets.filter((b) => b.severity === "HIGH").length;
  const exposed = buckets.filter((b) => b.status === "EXPOSED").length;
  return Math.max(0, Math.min(100, exposed * 5 + critical * 35 + high * 15));
};

export const mapExposureToBucket = (
  idx: number,
  item: PipelineBucketExposure,
  probeMap: Map<string, PipelineProbeResult>
): DiscoveredBucket => {
  const probe = probeMap.get(item.bucket);
  const status: DiscoveredBucket["status"] =
    item.status === "EXPOSED" ? "EXPOSED" : item.status === "ACCESS_DENIED" ? "SECURE" : "BLIND";
  const severity: DiscoveredBucket["severity"] =
    status === "EXPOSED" ? "HIGH" : status === "SECURE" ? "LOW" : "INFO";
  return {
    id: `pipeline-${idx}-${item.bucket}`,
    name: item.bucket,
    status,
    provider: "AWS S3",
    severity,
    discoveryMethod: "Deterministic-OSINT",
    discoverySource: item.discoverySource || "Fuzzing",
    httpStatus: probe?.http_status ?? item.http_status ?? 0,
    findings: [item.reason, probe?.list_error].filter(Boolean).join(" | "),
    aws_region: probe?.aws_region || undefined,
    timestamp: new Date().toISOString(),
    sampled_files: probe?.sampled_files || [],
  };
};

export async function executeScanFlow(params: {
  targetInput: string;
  scanProfile: ScanProfile;
  callbacks?: LiveScanCallbacks;
  addLog: (level: "INFO" | "WARN" | "ERROR" | "SUCCESS", message: string) => void;
  scanProfileLabel: string;
}): Promise<ScanResult> {
  const { targetInput, scanProfile, callbacks, addLog, scanProfileLabel } = params;
  const aborter = new AbortController();
  let canceled = false;
  const parsed = parseTargetInput(targetInput);
  const isBucketMode = !parsed.isDomain && parsed.bucketNames && parsed.bucketNames.length > 0;
  const abortError = () => {
    const err = new Error("Scan canceled by user");
    (err as any).name = "AbortError";
    return err;
  };

  if (isBucketMode && parsed.bucketNames) {
    callbacks?.onRegisterCancel?.(() => {
      canceled = true;
      aborter.abort();
    });
    addLog("INFO", `Direct bucket probe: ${parsed.bucketNames.join(", ")}`);
    callbacks?.onProgress?.(10, "Starting direct bucket probe...");
    const probe = await fetchJson<{ buckets: DiscoveredBucket[]; riskScore: number; management_summary?: string }>(
      "/scan/probe-buckets",
      { domain: "direct-bucket-scan", candidates: parsed.bucketNames },
      aborter.signal
    );
    if (canceled) throw abortError();
    addLog("SUCCESS", `Probe complete: ${probe.buckets.length} buckets, risk ${probe.riskScore}`);
    callbacks?.onProgress?.(100, `Direct probe complete: ${probe.buckets.length} bucket(s).`);
    const sensitiveCount = probe.buckets.filter((b) => b.has_sensitive_data).length;
    return {
      domain: parsed.bucketNames.join(", "),
      subdomainsFound: 0,
      riskScore: probe.riskScore,
      aiAnalysis:
        probe.management_summary ||
        `Direct bucket probe (no DNS/AI guessing). ${probe.buckets.length} bucket(s) probed; ${sensitiveCount} with sensitive data.`,
      generatedBuckets: parsed.bucketNames.length,
      generationSource: "deterministic",
      buckets: probe.buckets,
      reconRecords: [],
      missesAndErrors: [],
      executiveSummaryMarkdown: probe.management_summary || "",
    };
  }

  const domain = parsed.domain!;
  addLog("INFO", `Running pipeline [${scanProfileLabel}]: ${domain}`);
  const wsUrl = `${WS_BASE}/ws/scan`;

  const pipeline = await new Promise<S3PipelineResponse>((resolve, reject) => {
    let finished = false;
    const ws = new WebSocket(wsUrl);

    const closeSafely = () => {
      try {
        ws.close();
      } catch {}
    };

    callbacks?.onRegisterCancel?.(() => {
      if (finished) return;
      canceled = true;
      finished = true;
      aborter.abort();
      closeSafely();
      reject(abortError());
    });

    ws.onopen = () => {
      if (canceled) {
        finished = true;
        closeSafely();
        reject(abortError());
        return;
      }
      ws.send(JSON.stringify({ domain, scan_profile: scanProfile }));
    };

    ws.onmessage = (ev) => {
      try {
        const payload = JSON.parse(ev.data || "{}");
        const type = String(payload?.type || "").toLowerCase();
        if (type === "progress") {
          if (canceled) return;
          const stage = Number(payload?.stage || 0);
          const message = String(payload?.message || "Pipeline progress update");
          const pct = stage > 0 ? Math.min(95, Math.max(5, Math.round((stage / 7) * 100))) : 5;
          addLog("INFO", message);
          callbacks?.onLiveLog?.(message);
          callbacks?.onProgress?.(pct, message);
          return;
        }
        if (type === "hit") {
          if (canceled) return;
          const hit: WsScanHit = {
            bucket: String(payload?.bucket || ""),
            status: Number(payload?.status || 0),
            status_text: payload?.status_text,
            discoverySource: payload?.discoverySource,
          };
          if (hit.bucket) {
            addLog("SUCCESS", `Live hit: ${hit.bucket} (HTTP ${hit.status})`);
            callbacks?.onHit?.(hit);
          }
          return;
        }
        if (type === "complete") {
          if (canceled) {
            finished = true;
            closeSafely();
            reject(abortError());
            return;
          }
          finished = true;
          callbacks?.onProgress?.(100, "Pipeline complete.");
          callbacks?.onCompleteReport?.(payload?.report);
          closeSafely();
          resolve(payload?.pipeline as S3PipelineResponse);
          return;
        }
        if (type === "error") {
          finished = true;
          closeSafely();
          reject(new Error(payload?.message || "Pipeline websocket error"));
        }
      } catch (e: any) {
        if (!finished) {
          finished = true;
          closeSafely();
          reject(new Error(e?.message || "Failed to parse websocket payload"));
        }
      }
    };

    ws.onerror = () => {
      if (!finished) {
        finished = true;
        closeSafely();
        reject(new Error("WebSocket connection failed"));
      }
    };

    ws.onclose = () => {
      if (!finished) {
        finished = true;
        reject(new Error("Pipeline websocket closed before completion"));
      }
    };
  });

  const totalChecks =
    (pipeline.stage6.exposed_assets?.length || 0) + (pipeline.stage6.misses_and_errors?.length || 0);
  if (canceled) throw abortError();
  addLog("SUCCESS", `Pipeline completed: ${totalChecks} bucket checks`);
  return pipelineToScanResult(pipeline);
}
