import { useEffect, useMemo, useState } from "react";
import {
  ResponsiveContainer,
  LineChart,
  Line,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
} from "recharts";
import BucketRegionMap from "../components/BucketRegionMap";
import ReportDownloadButton from "../components/ReportDownloadButton";
import ViewInBrowserButton from "../components/ViewInBrowserButton";
import { API_BASE } from "../utils/helpers";

type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
type ScanKind = "probe" | "pipeline";

interface SampledFile {
  key: string;
  size: number;
  content_preview?: string;
}

interface MitreTag {
  pattern_name: string;
  mitre_tactic: string;
  mitre_technique_id: string;
  mitre_technique_name: string;
}

interface GreyNoiseEnrichment {
  ip: string;
  noise: boolean;
  classification: string;
  source: string;
  details: string;
}

interface ScanBucket {
  id?: string;
  name: string | null;
  httpStatus: number;
  status: string;
  severity?: SeverityLevel;
  aws_region?: string;
  has_sensitive_data?: boolean;
  sensitivity_reason?: string;
  findings?: string | null;
  provider?: string;
  discoveryMethod?: string;
  discoverySource?: string;
  timestamp?: string;
  sampled_files?: SampledFile[];
  mitre_tags?: MitreTag[];
  greynoise?: GreyNoiseEnrichment[];
}

interface ReconRecord {
  subdomain: string;
  cname_target?: string | null;
  ip_addresses?: string[];
  recordType?: string;
  value?: string;
  provider?: string;
}

interface ExecutionMetrics {
  stage_1?: number;
  stage_2?: number;
  stage_3?: number;
  stage_4?: number;
  stage_5?: number;
  stage_6?: number;
  stage_7?: number;
  total_runtime?: number;
}

interface StoredScan {
  kind: ScanKind;
  domain: string;
  scanned_at: string;
  results: ScanBucket[];
  riskScore: number;
  ai_summary?: string;
  ai_remediation?: string | Record<string, any> | any[] | null;
  ai_source?: string;

  // probe-specific
  candidate_count?: number;
  bucket_count?: number;

  // pipeline-specific
  recon_records?: ReconRecord[];
  subdomains_found?: number;
  active_subdomains?: string[];
  merged_subdomains?: string[];
  bucket_candidates?: string[];
  candidate_origin_ips?: string[];
  favicon_hash?: number | null;
  buckets_analyzed?: number;
  buckets_with_sensitive_files?: number;
  bucket_analyses?: any[];
  execution_metrics?: ExecutionMetrics;
}

type DashboardTab = "overview" | "history" | "findings" | "targets";

const SEV_CLASS: Record<string, string> = {
  CRITICAL: "bg-red-500/15 border-red-500/40 text-red-400",
  HIGH: "bg-orange-500/15 border-orange-500/40 text-orange-300",
  MEDIUM: "bg-yellow-500/15 border-yellow-500/40 text-yellow-300",
  LOW: "bg-green-500/15 border-green-500/40 text-green-400",
  INFO: "bg-blue-500/15 border-blue-500/40 text-blue-300",
};

const RISK_COLOR = (score: number) => {
  if (score >= 70) return "text-red-400";
  if (score >= 40) return "text-orange-300";
  if (score >= 20) return "text-yellow-300";
  return "text-green-400";
};

const KIND_BADGE: Record<ScanKind, string> = {
  probe: "bg-blue-500/10 border-blue-500/40 text-blue-300",
  pipeline: "bg-purple-500/10 border-purple-500/40 text-purple-300",
};

function formatTs(iso: string): string {
  try { return new Date(iso).toLocaleString(); } catch { return iso; }
}

function dayLabel(iso: string): string {
  try {
    return new Date(iso).toLocaleDateString("en-US", { month: "short", day: "numeric" });
  } catch {
    return iso;
  }
}

function formatBytes(n: number | undefined): string {
  if (n == null) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function aiRemediationText(v: unknown): string {
  if (!v) return "";
  if (typeof v === "string") return v;
  try { return JSON.stringify(v, null, 2); } catch { return String(v); }
}

export default function DashboardPanel() {
  const [scans, setScans] = useState<StoredScan[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [openScanIdx, setOpenScanIdx] = useState<number | null>(0);
  const [activeTab, setActiveTab] = useState<DashboardTab>("overview");
  const [selectedDomain, setSelectedDomain] = useState<string | null>(null);

  const loadScans = () => {
    setLoading(true);
    setError(null);
    fetch(`${API_BASE}/scans?kind=all&limit=200`)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((data) => {
        const s: StoredScan[] = (data.scans ?? []).map((row: any) => ({
          ...row,
          kind: (row.kind as ScanKind) || "probe",
          results: Array.isArray(row.results) ? row.results : [],
          riskScore: Number(row.riskScore ?? 0),
        }));
        setScans(s);
        setOpenScanIdx(s.length > 0 ? 0 : null);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(loadScans, []);

  // ── Aggregations (fully derived from DB) ────────────────────────────────
  const {
    exposedBuckets,
    criticalCount,
    sensitiveCount,
    uniqueDomains,
    domainList,
    avgRisk,
    mapBuckets,
    highRiskFindings,
    targetRows,
  } = useMemo(() => {
    const allBuckets = scans.flatMap((s) => s.results || []);
    const exposedBuckets = allBuckets.filter((b) => b.status === "EXPOSED");
    const criticalCount = allBuckets.filter((b) => b.severity === "CRITICAL").length;
    const sensitiveCount = allBuckets.filter((b) => b.has_sensitive_data).length;
    const uniqueDomains = new Set(scans.map((s) => s.domain)).size;
    const avgRisk = scans.length
      ? Math.round(scans.reduce((acc, s) => acc + (s.riskScore ?? 0), 0) / scans.length)
      : 0;

    // Pass every named bucket (region optional) so the map can render a
    // findings table even for entries without a known region.
    const mapBucketsSeen = new Set<string>();
    const mapBuckets = allBuckets
      .filter((b) => {
        if (!b.name) return false;
        if (mapBucketsSeen.has(b.name)) return false;
        mapBucketsSeen.add(b.name);
        return true;
      })
      .map((b) => ({
        name: b.name!,
        aws_region: b.aws_region,
        severity: b.severity,
        status: b.status,
        provider: b.provider,
        has_sensitive_data: b.has_sensitive_data,
        sampled_files_count: b.sampled_files?.length ?? 0,
        findings: b.findings ?? null,
        http_status: b.httpStatus,
      }));

    const highRiskFindings = scans
      .flatMap((s) =>
        (s.results || [])
          .filter((b) => b.name && ["CRITICAL", "HIGH", "MEDIUM"].includes(b.severity ?? ""))
          .map((b) => ({
            timestamp: formatTs(s.scanned_at),
            targetDomain: s.domain,
            kind: s.kind,
            bucketName: b.name!,
            awsRegion: b.aws_region ?? "unknown",
            severity: b.severity as "CRITICAL" | "HIGH" | "MEDIUM",
            httpStatus: b.httpStatus,
            status: b.status,
            findings: b.findings ?? (b.has_sensitive_data ? "Sensitive data detected" : "Public exposure"),
            hasSensitive: !!b.has_sensitive_data,
            mitreCount: b.mitre_tags?.length ?? 0,
            greynoiseCount: b.greynoise?.length ?? 0,
            sampledCount: b.sampled_files?.length ?? 0,
          }))
      )
      .slice(0, 60);

    // per-domain rollup
    const byDomain = new Map<
      string,
      {
        domain: string;
        scanCount: number;
        lastScanned: string;
        totalBuckets: number;
        exposed: number;
        critical: number;
        sensitive: number;
        avgRisk: number;
        maxRisk: number;
        kinds: Set<ScanKind>;
      }
    >();
    for (const s of scans) {
      const row = byDomain.get(s.domain) ?? {
        domain: s.domain,
        scanCount: 0,
        lastScanned: s.scanned_at,
        totalBuckets: 0,
        exposed: 0,
        critical: 0,
        sensitive: 0,
        avgRisk: 0,
        maxRisk: 0,
        kinds: new Set<ScanKind>(),
      };
      row.scanCount += 1;
      row.kinds.add(s.kind);
      if (!row.lastScanned || s.scanned_at > row.lastScanned) row.lastScanned = s.scanned_at;
      row.totalBuckets += (s.results || []).length;
      row.exposed += (s.results || []).filter((b) => b.status === "EXPOSED").length;
      row.critical += (s.results || []).filter((b) => b.severity === "CRITICAL").length;
      row.sensitive += (s.results || []).filter((b) => b.has_sensitive_data).length;
      row.avgRisk += s.riskScore ?? 0;
      row.maxRisk = Math.max(row.maxRisk, s.riskScore ?? 0);
      byDomain.set(s.domain, row);
    }
    const targetRows = Array.from(byDomain.values())
      .map((r) => ({
        ...r,
        avgRisk: r.scanCount ? Math.round(r.avgRisk / r.scanCount) : 0,
        kinds: Array.from(r.kinds),
      }))
      .sort((a, b) => (a.lastScanned < b.lastScanned ? 1 : -1));

    const domainList = targetRows.map((r) => ({
      domain: r.domain,
      scanCount: r.scanCount,
      lastScanned: r.lastScanned,
    }));

    return {
      exposedBuckets,
      criticalCount,
      sensitiveCount,
      uniqueDomains,
      domainList,
      avgRisk,
      mapBuckets,
      highRiskFindings,
      targetRows,
    };
  }, [scans]);

  const trendData = useMemo(() => {
    const source = selectedDomain
      ? scans.filter((s) => s.domain === selectedDomain)
      : scans;
    return source
      .slice(0, 15)
      .slice()
      .reverse()
      .map((s) => ({
        day: dayLabel(s.scanned_at),
        exposures: (s.results || []).filter((b) => b.status === "EXPOSED").length,
        risk: s.riskScore ?? 0,
      }));
  }, [scans, selectedDomain]);

  if (loading) {
    return (
      <div className="p-8 flex items-center justify-center min-h-[400px]">
        <div className="text-center space-y-3">
          <div className="w-8 h-8 border-2 border-cyber-accent border-t-transparent rounded-full animate-spin mx-auto" />
          <p className="text-cyber-muted text-sm">Loading scan data from MongoDB…</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-8 flex items-center justify-center min-h-[400px]">
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-6 text-center space-y-2 max-w-md">
          <p className="text-red-400 font-semibold">Failed to load dashboard</p>
          <p className="text-red-300/70 text-sm font-mono break-all">{error}</p>
          <button
            onClick={loadScans}
            className="mt-3 px-3 py-1.5 rounded bg-red-500/20 hover:bg-red-500/30 border border-red-500/40 text-red-200 text-xs"
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="dashboard-scroll p-8 max-w-7xl mx-auto space-y-6 animate-fade-in">
      {/* Header */}
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <div className="space-y-1">
          <h2 className="text-3xl font-bold text-white">Security Operations Dashboard</h2>
          <p className="text-cyber-muted text-sm">
            {scans.length === 0
              ? "No scans in MongoDB yet — run a scan from the Intelligent Recon page."
              : `${scans.length} scan${scans.length !== 1 ? "s" : ""} across ${uniqueDomains} target${uniqueDomains !== 1 ? "s" : ""} · avg risk ${avgRisk}/100`}
          </p>
        </div>
        <button
          onClick={loadScans}
          className="px-3 py-1.5 rounded bg-cyber-800/60 hover:bg-cyber-800 border border-cyber-700 text-cyber-text text-xs font-mono"
        >
          ⟳ Refresh DB
        </button>
      </div>

      {/* Stat Cards */}
      <div className="grid grid-cols-2 xl:grid-cols-6 gap-4">
        <StatCard label="Targets" value={uniqueDomains} color="text-cyber-text" />
        <StatCard label="Total Scans" value={scans.length} color="text-blue-300" />
        <StatCard label="Exposed Buckets" value={exposedBuckets.length} color="text-yellow-300" />
        <StatCard label="Critical" value={criticalCount} color="text-red-400" />
        <StatCard label="Sensitive Data" value={sensitiveCount} color="text-orange-300" />
        <StatCard label="Avg Risk" value={avgRisk} color={RISK_COLOR(avgRisk)} />
      </div>

      {/* Tabs */}
      <div className="flex space-x-1 border-b border-cyber-700 overflow-x-auto">
        {(["overview", "history", "findings", "targets"] as const).map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            className={`px-5 py-2.5 text-sm font-medium capitalize tracking-wide transition-colors whitespace-nowrap ${
              activeTab === tab
                ? "border-b-2 border-cyber-accent text-cyber-accent -mb-px"
                : "text-cyber-muted hover:text-cyber-text"
            }`}
          >
            {tab === "overview"
              ? "Overview"
              : tab === "history"
              ? "Scan History"
              : tab === "findings"
              ? "Findings"
              : "Targets"}
          </button>
        ))}
      </div>

      {/* ── OVERVIEW ── */}
      {activeTab === "overview" && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
            <div className="rounded-xl border border-cyber-700 bg-cyber-900/70 p-5 xl:col-span-1">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-base font-semibold text-cyber-text">
                  Scanned Domains
                  <span className="ml-2 text-xs font-normal text-cyber-muted">
                    ({domainList.length})
                  </span>
                </h3>
                {selectedDomain && (
                  <button
                    onClick={() => setSelectedDomain(null)}
                    className="text-[11px] font-mono text-cyber-accent hover:text-white transition-colors"
                  >
                    Clear
                  </button>
                )}
              </div>
              <div className="space-y-1.5 max-h-[260px] overflow-y-auto pr-1">
                <button
                  onClick={() => setSelectedDomain(null)}
                  className={`w-full text-left rounded-md px-3 py-2 text-xs font-mono transition-colors border ${
                    selectedDomain === null
                      ? "border-cyber-accent bg-cyber-accent/10 text-cyber-accent"
                      : "border-cyber-700/50 bg-cyber-900/40 text-cyber-muted hover:bg-cyber-800/40 hover:text-cyber-text"
                  }`}
                >
                  All domains <span className="text-[10px] opacity-70">(aggregated)</span>
                </button>
                {domainList.length === 0 ? (
                  <EmptyState text="No domains yet." />
                ) : (
                  domainList.map((d) => (
                    <button
                      key={d.domain}
                      onClick={() => setSelectedDomain(d.domain)}
                      className={`w-full text-left rounded-md px-3 py-2 text-xs font-mono transition-colors border flex items-center justify-between gap-2 ${
                        selectedDomain === d.domain
                          ? "border-cyber-accent bg-cyber-accent/10 text-cyber-accent"
                          : "border-cyber-700/50 bg-cyber-900/40 text-cyber-text hover:bg-cyber-800/40"
                      }`}
                    >
                      <span className="truncate">{d.domain}</span>
                      <span className="text-[10px] text-cyber-muted shrink-0">
                        {d.scanCount} scan{d.scanCount !== 1 ? "s" : ""}
                      </span>
                    </button>
                  ))
                )}
              </div>
            </div>

            <div className="rounded-xl border border-cyber-700 bg-cyber-900/70 p-5 xl:col-span-2">
              <h3 className="text-base font-semibold text-cyber-text mb-4">
                Exposure Trend
                <span className="ml-2 text-xs font-normal text-cyber-muted">
                  {selectedDomain
                    ? `${selectedDomain} · last ${trendData.length} scan${trendData.length !== 1 ? "s" : ""}`
                    : `all domains · last ${trendData.length} scan${trendData.length !== 1 ? "s" : ""}`}
                </span>
              </h3>
              <div className="h-[260px]">
                {trendData.length > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={trendData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#24324d" />
                      <XAxis dataKey="day" stroke="#8fa4c7" tick={{ fontSize: 11 }} />
                      <YAxis stroke="#8fa4c7" tick={{ fontSize: 11 }} />
                      <Tooltip
                        contentStyle={{ backgroundColor: "#0f1626", border: "1px solid #32425f", color: "#dbe7ff" }}
                        labelStyle={{ color: "#dbe7ff" }}
                      />
                      <Line type="monotone" dataKey="exposures" name="Exposed" stroke="#ef4444" strokeWidth={2.5} dot={{ r: 4 }} />
                      <Line type="monotone" dataKey="risk" name="Risk Score" stroke="#f59e0b" strokeWidth={1.5} dot={false} strokeDasharray="4 2" />
                    </LineChart>
                  </ResponsiveContainer>
                ) : (
                  <EmptyState
                    text={
                      selectedDomain
                        ? `No trend data for ${selectedDomain}.`
                        : "No trend data yet — run a scan first."
                    }
                  />
                )}
              </div>
            </div>
          </div>

          <BucketRegionMap buckets={mapBuckets} />

          {scans[0]?.ai_summary && (
            <div className="rounded-xl border border-cyber-700 bg-cyber-900/70 p-5 space-y-4">
              <div className="flex items-center justify-between gap-3 flex-wrap">
                <h3 className="text-base font-semibold text-cyber-text">
                  Latest AI Analysis — {scans[0].domain}
                  <span className={`ml-3 px-2 py-0.5 rounded border text-[10px] uppercase tracking-wider ${KIND_BADGE[scans[0].kind]}`}>
                    {scans[0].kind}
                  </span>
                </h3>
                <div className="flex items-center gap-3">
                  <span className="text-xs text-cyber-muted font-mono">{formatTs(scans[0].scanned_at)}</span>
                  <ReportDownloadButton
                    markdown={scans[0].ai_summary || ""}
                    domain={scans[0].domain}
                    label="Download Report"
                  />
                </div>
              </div>
              <div className="rounded-lg bg-cyber-900/50 border border-cyber-700/50 p-4 text-sm text-cyber-muted leading-relaxed whitespace-pre-wrap font-mono max-h-[300px] overflow-y-auto">
                {scans[0].ai_summary}
              </div>
              {!!scans[0].ai_remediation && (
                <>
                  <h4 className="text-sm font-semibold text-cyber-text">Remediation</h4>
                  <div className="rounded-lg bg-black/40 border border-green-900/40 p-4 text-sm text-green-300 leading-relaxed whitespace-pre-wrap font-mono max-h-[240px] overflow-y-auto">
                    {aiRemediationText(scans[0].ai_remediation)}
                  </div>
                </>
              )}
            </div>
          )}
        </div>
      )}

      {/* ── SCAN HISTORY ── */}
      {activeTab === "history" && (
        <div className="space-y-4">
          {scans.length === 0 ? (
            <EmptyState text="No scans stored in MongoDB yet." />
          ) : (
            scans.map((scan, idx) => {
              const exposed = (scan.results || []).filter((b) => b.status === "EXPOSED").length;
              const critical = (scan.results || []).filter((b) => b.severity === "CRITICAL").length;
              const sensitive = (scan.results || []).filter((b) => b.has_sensitive_data).length;
              const isOpen = openScanIdx === idx;
              return (
                <div key={`${scan.domain}-${idx}`} className="rounded-xl border border-cyber-700 bg-cyber-900/70 overflow-hidden">
                  <button
                    onClick={() => setOpenScanIdx(isOpen ? null : idx)}
                    className="w-full text-left px-5 py-4 flex items-center gap-4 hover:bg-cyber-800/30 transition-colors"
                  >
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-semibold text-cyber-text truncate">{scan.domain}</span>
                        <span className={`px-2 py-0.5 rounded border text-[10px] uppercase tracking-wider ${KIND_BADGE[scan.kind]}`}>
                          {scan.kind}
                        </span>
                      </div>
                      <div className="text-xs text-cyber-muted mt-0.5">{formatTs(scan.scanned_at)}</div>
                    </div>
                    <div className="flex items-center gap-4 text-xs font-mono">
                      <span className="text-cyber-muted">{(scan.results || []).length} buckets</span>
                      <span className="text-yellow-300">{exposed} exposed</span>
                      <span className="text-red-400">{critical} critical</span>
                      {sensitive > 0 && <span className="text-orange-300">{sensitive} sensitive</span>}
                      <span className={`font-bold text-base ${RISK_COLOR(scan.riskScore)}`}>
                        {scan.riskScore ?? 0}
                        <span className="text-xs font-normal text-cyber-muted ml-1">risk</span>
                      </span>
                    </div>
                    <span className="text-cyber-muted text-xs">{isOpen ? "▲" : "▼"}</span>
                  </button>

                  {isOpen && <ScanDetail scan={scan} />}
                </div>
              );
            })
          )}
        </div>
      )}

      {/* ── FINDINGS ── */}
      {activeTab === "findings" && (
        <div className="rounded-xl border border-cyber-700 bg-cyber-900/70 p-5">
          <h3 className="text-base font-semibold text-cyber-text mb-4">
            All High-Risk Findings
            <span className="ml-2 text-xs font-normal text-cyber-muted">({highRiskFindings.length} total)</span>
          </h3>
          {highRiskFindings.length === 0 ? (
            <EmptyState text="No high-risk findings yet." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm font-mono text-cyber-muted">
                <thead className="text-xs uppercase tracking-wide border-b border-cyber-700">
                  <tr>
                    <th className="py-3 pr-4">Timestamp</th>
                    <th className="py-3 pr-4">Target</th>
                    <th className="py-3 pr-4">Source</th>
                    <th className="py-3 pr-4">Bucket</th>
                    <th className="py-3 pr-4">Region</th>
                    <th className="py-3 pr-4">HTTP</th>
                    <th className="py-3 pr-4">Severity</th>
                    <th className="py-3 pr-4">Intel</th>
                    <th className="py-3">Findings</th>
                  </tr>
                </thead>
                <tbody>
                  {highRiskFindings.map((item, idx) => (
                    <tr key={idx} className="border-b border-cyber-700/30 hover:bg-cyber-800/20">
                      <td className="py-3 pr-4 text-xs">{item.timestamp}</td>
                      <td className="py-3 pr-4 text-cyber-text">{item.targetDomain}</td>
                      <td className="py-3 pr-4">
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] uppercase ${KIND_BADGE[item.kind]}`}>
                          {item.kind}
                        </span>
                      </td>
                      <td className="py-3 pr-4 text-cyber-text">
                        <div className="flex items-center gap-2">
                          <span className="truncate">{item.bucketName}</span>
                          <ViewInBrowserButton
                            bucketName={item.bucketName}
                            status={item.status}
                            httpStatus={item.httpStatus}
                            variant="iconOnly"
                          />
                        </div>
                      </td>
                      <td className="py-3 pr-4">{item.awsRegion}</td>
                      <td className="py-3 pr-4">
                        <span className={item.httpStatus === 200 ? "text-green-400" : "text-yellow-300"}>
                          {item.httpStatus}
                        </span>
                      </td>
                      <td className="py-3 pr-4">
                        <span className={`px-2 py-0.5 rounded border text-xs font-bold ${SEV_CLASS[item.severity] ?? ""}`}>
                          {item.severity}
                        </span>
                      </td>
                      <td className="py-3 pr-4 text-[11px]">
                        {item.hasSensitive && <span className="text-orange-300 mr-2">sensitive</span>}
                        {item.mitreCount > 0 && <span className="text-purple-300 mr-2">MITRE×{item.mitreCount}</span>}
                        {item.greynoiseCount > 0 && <span className="text-cyan-300 mr-2">IP×{item.greynoiseCount}</span>}
                        {item.sampledCount > 0 && <span className="text-blue-300">files×{item.sampledCount}</span>}
                      </td>
                      <td className="py-3 max-w-xs truncate">{item.findings}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* ── TARGETS ── */}
      {activeTab === "targets" && (
        <div className="rounded-xl border border-cyber-700 bg-cyber-900/70 p-5">
          <h3 className="text-base font-semibold text-cyber-text mb-4">
            Targets <span className="ml-2 text-xs font-normal text-cyber-muted">({targetRows.length} unique)</span>
          </h3>
          {targetRows.length === 0 ? (
            <EmptyState text="No targets yet." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm font-mono text-cyber-muted">
                <thead className="text-xs uppercase tracking-wide border-b border-cyber-700">
                  <tr>
                    <th className="py-3 pr-4">Domain</th>
                    <th className="py-3 pr-4">Scans</th>
                    <th className="py-3 pr-4">Kinds</th>
                    <th className="py-3 pr-4">Last Scanned</th>
                    <th className="py-3 pr-4">Buckets</th>
                    <th className="py-3 pr-4">Exposed</th>
                    <th className="py-3 pr-4">Critical</th>
                    <th className="py-3 pr-4">Sensitive</th>
                    <th className="py-3 pr-4">Avg Risk</th>
                    <th className="py-3">Max Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {targetRows.map((row) => {
                    const handleSelect = () => {
                      setSelectedDomain(row.domain);
                      setActiveTab("overview");
                    };
                    return (
                      <tr
                        key={row.domain}
                        onClick={handleSelect}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            handleSelect();
                          }
                        }}
                        tabIndex={0}
                        role="button"
                        aria-label={`Show exposure trend for ${row.domain}`}
                        className="border-b border-cyber-700/30 hover:bg-cyber-800/30 cursor-pointer focus:outline-none focus:bg-cyber-800/40"
                      >
                        <td className="py-3 pr-4 text-cyber-text">{row.domain}</td>
                        <td className="py-3 pr-4">{row.scanCount}</td>
                        <td className="py-3 pr-4">
                          {row.kinds.map((k) => (
                            <span key={k} className={`inline-block mr-1 px-1.5 py-0.5 rounded border text-[10px] uppercase ${KIND_BADGE[k]}`}>
                              {k}
                            </span>
                          ))}
                        </td>
                        <td className="py-3 pr-4 text-xs">{formatTs(row.lastScanned)}</td>
                        <td className="py-3 pr-4">{row.totalBuckets}</td>
                        <td className="py-3 pr-4 text-yellow-300">{row.exposed}</td>
                        <td className="py-3 pr-4 text-red-400">{row.critical}</td>
                        <td className="py-3 pr-4 text-orange-300">{row.sensitive}</td>
                        <td className={`py-3 pr-4 font-bold ${RISK_COLOR(row.avgRisk)}`}>{row.avgRisk}</td>
                        <td className={`py-3 font-bold ${RISK_COLOR(row.maxRisk)}`}>{row.maxRisk}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────
// Scan detail (expanded row in Scan History). Everything below is rendered
// exclusively from the MongoDB document.
// ─────────────────────────────────────────────────────────────────────────
function ScanDetail({ scan }: { scan: StoredScan }) {
  return (
    <div className="border-t border-cyber-700/50 px-5 pb-5 pt-4 space-y-4">
      {/* Pipeline-only meta */}
      {scan.kind === "pipeline" && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <MiniStat label="Subdomains" value={scan.subdomains_found ?? scan.merged_subdomains?.length ?? 0} />
          <MiniStat label="Candidates" value={scan.bucket_candidates?.length ?? 0} />
          <MiniStat label="Analyzed" value={scan.buckets_analyzed ?? 0} />
          <MiniStat label="Sensitive" value={scan.buckets_with_sensitive_files ?? 0} />
        </div>
      )}

      {scan.kind === "probe" && (
        <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
          <MiniStat label="Candidates" value={scan.candidate_count ?? scan.results?.length ?? 0} />
          <MiniStat label="Buckets Tested" value={scan.bucket_count ?? scan.results?.length ?? 0} />
          <MiniStat label="AI Source" value={scan.ai_source ?? "—"} />
        </div>
      )}

      {/* Execution metrics (pipeline) */}
      {scan.execution_metrics && (
        <ExecutionTimeline metrics={scan.execution_metrics} />
      )}

      {/* AI summary */}
      {scan.ai_summary && (
        <div>
          <div className="flex items-center justify-between mb-2 gap-3">
            <div className="text-xs font-semibold uppercase tracking-widest text-cyber-muted">
              AI Summary
              {scan.ai_source && <span className="ml-2 normal-case text-cyber-700">({scan.ai_source})</span>}
            </div>
            <ReportDownloadButton
              markdown={scan.ai_summary}
              domain={scan.domain}
              label="Download"
            />
          </div>
          <div className="rounded-lg bg-cyber-900/50 border border-cyber-700/50 p-3 text-sm text-cyber-muted leading-relaxed whitespace-pre-wrap font-mono max-h-[260px] overflow-y-auto">
            {scan.ai_summary}
          </div>
        </div>
      )}

      {/* Remediation */}
      {!!scan.ai_remediation && (
        <div>
          <div className="text-xs font-semibold uppercase tracking-widest text-cyber-muted mb-2">Remediation</div>
          <div className="rounded-lg bg-black/40 border border-green-900/40 p-3 text-sm text-green-300 whitespace-pre-wrap font-mono max-h-[240px] overflow-y-auto">
            {aiRemediationText(scan.ai_remediation)}
          </div>
        </div>
      )}

      {/* Recon records (pipeline) */}
      {scan.recon_records && scan.recon_records.length > 0 && (
        <div>
          <div className="text-xs font-semibold uppercase tracking-widest text-cyber-muted mb-2">
            Recon Records ({scan.recon_records.length})
          </div>
          <div className="overflow-x-auto rounded-lg border border-cyber-700/50">
            <table className="w-full text-left text-xs font-mono text-cyber-muted">
              <thead className="border-b border-cyber-700 bg-cyber-900/60 text-cyber-muted/70 uppercase tracking-wide">
                <tr>
                  <th className="py-2 px-3">Subdomain</th>
                  <th className="py-2 px-3">Type</th>
                  <th className="py-2 px-3">Value</th>
                  <th className="py-2 px-3">Provider</th>
                </tr>
              </thead>
              <tbody>
                {scan.recon_records.slice(0, 40).map((r, i) => (
                  <tr key={i} className="border-b border-cyber-700/20">
                    <td className="py-1.5 px-3 text-cyber-text">{r.subdomain}</td>
                    <td className="py-1.5 px-3">{r.recordType ?? "—"}</td>
                    <td className="py-1.5 px-3 break-all">{r.value ?? "—"}</td>
                    <td className="py-1.5 px-3">{r.provider ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Buckets detail with richer drill-in */}
      {scan.results && scan.results.length > 0 && (
        <div>
          <div className="text-xs font-semibold uppercase tracking-widest text-cyber-muted mb-2">
            Bucket Results ({scan.results.length})
          </div>
          <div className="space-y-2">
            {scan.results.map((b, bi) => (
              <BucketRow key={bi} bucket={b} />
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function BucketRow({ bucket }: { bucket: ScanBucket }) {
  const [open, setOpen] = useState(false);
  const hasDetail =
    (bucket.sampled_files?.length ?? 0) > 0 ||
    (bucket.mitre_tags?.length ?? 0) > 0 ||
    (bucket.greynoise?.length ?? 0) > 0 ||
    !!bucket.sensitivity_reason;

  const toggle = () => hasDetail && setOpen((o) => !o);

  return (
    <div className="rounded-lg border border-cyber-700/50 bg-cyber-900/40">
      {/*
        We use a div + role="button" instead of a real <button> here because
        we need to nest an <a> ("View in Browser") inside this row, and
        nesting interactive elements inside a <button> is invalid HTML.
      */}
      <div
        role={hasDetail ? "button" : undefined}
        tabIndex={hasDetail ? 0 : -1}
        onClick={toggle}
        onKeyDown={(e) => {
          if (!hasDetail) return;
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            toggle();
          }
        }}
        aria-expanded={hasDetail ? open : undefined}
        className={`w-full flex items-center gap-3 px-3 py-2 text-xs font-mono ${
          hasDetail ? "hover:bg-cyber-800/40 cursor-pointer" : "cursor-default"
        }`}
      >
        <div className="flex-1 min-w-0 flex items-center gap-2">
          <span className="truncate text-cyber-text">{bucket.name ?? "—"}</span>
          <ViewInBrowserButton
            bucketName={bucket.name}
            status={bucket.status}
            httpStatus={bucket.httpStatus}
            variant="compact"
          />
        </div>
        <span className={bucket.httpStatus === 200 ? "text-green-400" : "text-yellow-300"}>{bucket.httpStatus}</span>
        <span className="text-cyber-muted w-20 text-left">{bucket.status}</span>
        {bucket.severity && (
          <span className={`px-1.5 py-0.5 rounded border text-[10px] ${SEV_CLASS[bucket.severity] ?? ""}`}>
            {bucket.severity}
          </span>
        )}
        <span className="w-24 text-left text-cyber-muted">{bucket.aws_region ?? "—"}</span>
        {bucket.has_sensitive_data && <span className="text-orange-300">sensitive</span>}
        {hasDetail && <span className="text-cyber-muted">{open ? "▲" : "▼"}</span>}
      </div>
      {open && hasDetail && (
        <div className="border-t border-cyber-700/50 px-3 py-3 space-y-3 text-xs">
          {bucket.findings && (
            <div>
              <span className="uppercase tracking-widest text-cyber-muted/70 text-[10px]">Findings</span>
              <div className="text-cyber-text font-mono mt-1">{bucket.findings}</div>
            </div>
          )}
          {bucket.sensitivity_reason && (
            <div>
              <span className="uppercase tracking-widest text-cyber-muted/70 text-[10px]">Sensitivity Reason</span>
              <div className="text-cyber-text font-mono mt-1">{bucket.sensitivity_reason}</div>
            </div>
          )}

          {(bucket.sampled_files?.length ?? 0) > 0 && (
            <div>
              <span className="uppercase tracking-widest text-cyber-muted/70 text-[10px]">
                Sampled Files ({bucket.sampled_files!.length})
              </span>
              <div className="mt-1 space-y-1">
                {bucket.sampled_files!.map((f, i) => (
                  <details key={i} className="bg-cyber-900/60 border border-cyber-700/40 rounded px-2 py-1.5">
                    <summary className="cursor-pointer text-cyber-text font-mono truncate">
                      {f.key} <span className="text-cyber-muted ml-2">{formatBytes(f.size)}</span>
                    </summary>
                    {f.content_preview && (
                      <pre className="mt-2 text-[10px] text-cyber-muted whitespace-pre-wrap break-all max-h-32 overflow-y-auto">
                        {f.content_preview}
                      </pre>
                    )}
                  </details>
                ))}
              </div>
            </div>
          )}

          {(bucket.mitre_tags?.length ?? 0) > 0 && (
            <div>
              <span className="uppercase tracking-widest text-cyber-muted/70 text-[10px]">
                MITRE ATT&amp;CK ({bucket.mitre_tags!.length})
              </span>
              <div className="mt-1 flex flex-wrap gap-1.5">
                {bucket.mitre_tags!.map((t, i) => (
                  <span
                    key={i}
                    className="px-2 py-0.5 rounded border border-purple-500/40 bg-purple-500/10 text-purple-200 text-[10px]"
                    title={`${t.mitre_tactic} · ${t.mitre_technique_name}`}
                  >
                    {t.mitre_technique_id} · {t.pattern_name}
                  </span>
                ))}
              </div>
            </div>
          )}

          {(bucket.greynoise?.length ?? 0) > 0 && (
            <div>
              <span className="uppercase tracking-widest text-cyber-muted/70 text-[10px]">
                GreyNoise Intel ({bucket.greynoise!.length})
              </span>
              <div className="mt-1 overflow-x-auto">
                <table className="w-full text-left text-[11px] font-mono">
                  <thead className="text-cyber-muted/70">
                    <tr>
                      <th className="py-1 pr-3">IP</th>
                      <th className="py-1 pr-3">Noise</th>
                      <th className="py-1 pr-3">Classification</th>
                      <th className="py-1 pr-3">Source</th>
                      <th className="py-1">Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {bucket.greynoise!.map((g, i) => (
                      <tr key={i} className="border-t border-cyber-700/30">
                        <td className="py-1 pr-3 text-cyber-text">{g.ip}</td>
                        <td className="py-1 pr-3">{g.noise ? "yes" : "no"}</td>
                        <td className="py-1 pr-3">{g.classification}</td>
                        <td className="py-1 pr-3">{g.source}</td>
                        <td className="py-1 text-cyber-muted">{g.details}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function ExecutionTimeline({ metrics }: { metrics: ExecutionMetrics }) {
  const stages: Array<[keyof ExecutionMetrics, string, string]> = [
    ["stage_1", "Stage 1", "bg-emerald-500"],
    ["stage_2", "Stage 2", "bg-teal-500"],
    ["stage_3", "Stage 3", "bg-blue-500"],
    ["stage_4", "Stage 4", "bg-violet-500"],
    ["stage_5", "Stage 5", "bg-amber-500"],
    ["stage_6", "Stage 6", "bg-red-500"],
    ["stage_7", "Stage 7", "bg-pink-500"],
  ];
  const total = metrics.total_runtime || stages.reduce((a, [k]) => a + (metrics[k] ?? 0), 0) || 1;

  return (
    <div>
      <div className="text-xs font-semibold uppercase tracking-widest text-cyber-muted mb-2 flex items-center gap-3">
        Execution Timeline
        {metrics.total_runtime != null && (
          <span className="text-cyber-accent font-mono normal-case">Total: {metrics.total_runtime.toFixed(2)}s</span>
        )}
      </div>
      <div className="space-y-1.5">
        {stages.map(([key, label, color]) => {
          const v = metrics[key];
          const pct = v != null ? Math.min(100, (v / total) * 100) : 0;
          return (
            <div key={key} className="flex items-center gap-3">
              <div className="w-20 text-[11px] font-bold text-white">{label}</div>
              <div className="flex-1 h-2.5 bg-cyber-900/60 rounded-full overflow-hidden border border-cyber-700/40">
                {v != null ? (
                  <div className={`h-full ${color} rounded-full transition-all duration-700`} style={{ width: `${Math.max(pct, 2)}%` }} />
                ) : (
                  <div className="h-full w-full bg-cyber-700/20 flex items-center justify-center">
                    <span className="text-[9px] text-cyber-muted/50">SKIPPED</span>
                  </div>
                )}
              </div>
              <span className="w-14 text-right text-[11px] font-mono text-cyber-muted">
                {v != null ? `${v.toFixed(2)}s` : "—"}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function StatCard({ label, value, color }: { label: string; value: number | string; color: string }) {
  return (
    <div className="rounded-xl border border-cyber-700 bg-cyber-900/70 p-5">
      <div className="text-xs uppercase tracking-wider text-cyber-muted">{label}</div>
      <div className={`mt-2 text-3xl font-bold ${color}`}>{value}</div>
    </div>
  );
}

function MiniStat({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="rounded-lg border border-cyber-700/50 bg-cyber-900/40 px-3 py-2">
      <div className="text-[10px] uppercase tracking-wider text-cyber-muted">{label}</div>
      <div className="text-lg font-bold text-cyber-text font-mono">{value}</div>
    </div>
  );
}

function EmptyState({ text }: { text: string }) {
  return <div className="flex items-center justify-center h-32 text-cyber-muted text-sm">{text}</div>;
}
