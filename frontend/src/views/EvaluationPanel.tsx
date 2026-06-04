import React, { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { API_BASE } from "../utils/helpers";

// ─── Types mirror /api/v2/evaluation/* payloads ────────────────────────

interface EvalSummary {
  ground_truth_size: number;
  benchmark_runs: boolean;
  latest_benchmark_at: string | null;
  ai_audit_runs: boolean;
  reliability_runs: boolean;
  per_stage_samples: number;
}

interface ToolBenchmarkRow {
  tool_name: string;
  total_findings: number;
  runtime_seconds: number;
  precision?: number;
  recall?: number;
  f1?: number;
  binary_available?: boolean;
  has_ai_analysis?: boolean;
  dangerous_files_found?: number;
  has_risk_score?: boolean;
  has_executive_summary?: boolean;
  has_cloudflare_bypass?: boolean;
  has_js_scraping?: boolean;
}

interface BenchmarkReport {
  available: boolean;
  tools?: ToolBenchmarkRow[];
  jaccard_matrix?: Record<string, Record<string, number>>;
  unique_vs_shared?: Record<string, { unique: number; shared: number }>;
  created_at?: string | null;
}

interface StageRow {
  slug: string;
  stage_id: number;
  runs_observed: number;
  avg_precision: number;
  avg_recall: number;
  avg_runtime_ms: number;
  p50_runtime_ms?: number;
  p95_runtime_ms?: number;
  p99_runtime_ms?: number;
  tokens_saved_ratio?: number | null;
  missed_recall_estimate?: number | null;
  not_measured?: boolean;
  reason?: string | null;
}

interface OverallClassification {
  available: boolean;
  confusion?: { tp: number; fp: number; tn: number; fn: number };
  precision?: number;
  recall?: number;
  f1?: number;
  specificity?: number;
  accuracy?: number;
  support?: number;
}

interface PerStageReport {
  available: boolean;
  stages: StageRow[];
  total_runs: number;
  overall?: OverallClassification;
}

interface MethodologyStat {
  name: string;
  alpha?: number;
  z?: number;
  used_for: string[];
  interpretation?: string;
}

interface Methodology {
  tp_definition: string;
  statistical_methods: MethodologyStat[];
  baselines: { name: string; mode: string }[];
  threats_to_validity: string[];
}

type TabKey = "summary" | "noise-reduction" | "benchmark" | "per-stage" | "methodology";

// Noise Reduction (relocated from System Analytics) — uses /analytics/metrics
interface NoiseMetricsData {
  total_generated: number;
  filtered_404: number;
  actionable: number;
  filter_pct: number;
}
interface DatasetInfoData {
  total_scans: number;
  pipeline_scans: number;
  probe_scans: number;
  latest_scanned_at: string | null;
}
interface AnalyticsMetricsResponse {
  noise: NoiseMetricsData;
  dataset: DatasetInfoData;
}

// ─── Helpers ───────────────────────────────────────────────────────────

const tooltipStyle = {
  contentStyle: {
    backgroundColor: "#0f1626",
    border: "1px solid #32425f",
    color: "#dbe7ff",
    borderRadius: 6,
    fontSize: 12,
  },
  labelStyle: { color: "#dbe7ff" },
};

const fmtPct = (n: number) => `${(n * 100).toFixed(1)}%`;
const fmtMs = (n: number) => `${n.toFixed(0)} ms`;

async function fetchJson<T>(path: string): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`);
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);
  return (await res.json()) as T;
}

// ─── Panel ─────────────────────────────────────────────────────────────

export default function EvaluationPanel() {
  const [tab, setTab] = useState<TabKey>("summary");

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-6 animate-fade-in">
      <div className="space-y-1">
        <h2 className="text-3xl font-bold text-white">Evaluation</h2>
        <p className="text-cyber-muted text-sm">
          Rigorous, ground-truth-backed metrics — baselines, per-stage breakdowns, methodology.
          <span className="ml-2 px-2 py-0.5 rounded border border-cyber-accent/40 bg-cyber-accent/10 text-[10px] uppercase tracking-wider text-cyber-accent">
            /api/v2/evaluation
          </span>
        </p>
      </div>

      <nav className="flex flex-wrap gap-2 border-b border-cyber-700/60 pb-1">
        {([
          ["summary", "Overview"],
          ["noise-reduction", "Noise Reduction"],
          ["benchmark", "Tool Benchmark"],
          ["per-stage", "Per-Stage"],
          ["methodology", "Methodology"],
        ] as [TabKey, string][]).map(([key, label]) => (
          <button
            key={key}
            onClick={() => setTab(key)}
            className={`px-3 py-1.5 text-xs font-mono rounded-t border-x border-t ${
              tab === key
                ? "bg-cyber-accent/10 border-cyber-accent/40 text-cyber-accent"
                : "bg-cyber-900/50 border-cyber-700/60 text-cyber-muted hover:text-cyber-text"
            }`}
          >
            {label}
          </button>
        ))}
      </nav>

      {tab === "summary" && <SummaryTab />}
      {tab === "noise-reduction" && <NoiseReductionTab />}
      {tab === "benchmark" && <BenchmarkTab />}
      {tab === "per-stage" && <PerStageTab />}
      {tab === "methodology" && <MethodologyTab />}
    </div>
  );
}

// ─── Noise Reduction (relocated from System Analytics) ─────────────────

const fmtInt = (n: number | null | undefined) => (n ?? 0).toLocaleString();
const fmtPctRaw = (n: number | null | undefined, digits = 1) =>
  `${(n ?? 0).toFixed(digits)}%`;
const toNum = (v: unknown) => (typeof v === "number" ? v : Number(v) || 0);
const fmtTs = (iso: string | null) => {
  if (!iso) return "—";
  try { return new Date(iso).toLocaleString(); } catch { return iso; }
};

function NoiseReductionTab() {
  const [data, setData] = useState<AnalyticsMetricsResponse | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadMetrics = () => {
    setLoading(true);
    setErr(null);
    fetch(`${API_BASE}/analytics/metrics`)
      .then(async (r) => {
        if (!r.ok) {
          const text = await r.text().catch(() => "");
          throw new Error(text || `HTTP ${r.status}`);
        }
        return r.json() as Promise<AnalyticsMetricsResponse>;
      })
      .then((json) => setData(json))
      .catch((e) => setErr(e?.message || "Unknown error"))
      .finally(() => setLoading(false));
  };

  useEffect(loadMetrics, []);

  if (err) return <ErrorState msg={err} />;
  if (loading || !data) return <LoadingState />;

  const { noise, dataset } = data;
  const hasData = dataset.total_scans > 0 && noise.total_generated > 0;
  const noisePie = [
    { name: "Filtered (404)", value: noise.filtered_404, color: "#64748b" },
    { name: "Actionable (200/403)", value: noise.actionable, color: "#10b981" },
  ];

  return (
    <div className="space-y-5">
      <div className="flex items-start justify-between gap-4 flex-wrap">
        <p className="text-[11px] text-cyber-muted/80 font-mono">
          {dataset.total_scans} scan{dataset.total_scans === 1 ? "" : "s"} ·{" "}
          {dataset.pipeline_scans} pipeline · {dataset.probe_scans} probe · last {fmtTs(dataset.latest_scanned_at)}
        </p>
        <button
          onClick={loadMetrics}
          className="px-3 py-1.5 rounded bg-cyber-800/60 hover:bg-cyber-800 border border-cyber-700 text-cyber-text text-xs font-mono"
        >
          ⟳ Refresh
        </button>
      </div>

      {!hasData && (
        <div className="rounded-xl border border-yellow-500/30 bg-yellow-500/10 p-4 text-yellow-200 text-sm">
          No candidates generated yet — run a scan from <span className="font-semibold">Intelligent Recon</span> to populate these metrics.
        </div>
      )}

      <div className="relative rounded-xl border border-cyber-700 bg-cyber-900/70 p-5 overflow-hidden">
        <div className="absolute -top-12 -right-12 w-40 h-40 rounded-full blur-3xl bg-emerald-500/10" />
        <div className="relative flex items-start justify-between">
          <div className="space-y-2">
            <div className="text-[11px] uppercase tracking-widest text-cyber-muted">Noise Reduction</div>
            <div className="text-4xl font-bold font-mono text-emerald-400">
              {fmtPctRaw(noise.filter_pct, 1)}
            </div>
            <div className="text-xs text-cyber-muted">
              {fmtInt(noise.filtered_404)} filtered / {fmtInt(noise.total_generated)} generated
            </div>
          </div>
          <div className="w-10 h-10 rounded-lg flex items-center justify-center bg-emerald-500/10 text-emerald-400">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="w-5 h-5">
              <path d="M3 12h3l3-8 4 16 3-8h5" />
            </svg>
          </div>
        </div>
      </div>

      <SectionCard
        title="Signal vs Noise"
        subtitle="Candidates filtered as 404s before reaching the AI layer"
      >
        <div className="h-[280px]">
          {noise.total_generated > 0 ? (
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={noisePie}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={70}
                  outerRadius={110}
                  paddingAngle={2}
                  stroke="#0b1121"
                >
                  {noisePie.map((entry, i) => (
                    <Cell key={i} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  {...tooltipStyle}
                  formatter={(val: unknown) => fmtInt(toNum(val)) + " buckets"}
                />
                <Legend
                  verticalAlign="bottom"
                  height={28}
                  wrapperStyle={{ fontSize: 12, color: "#8fa4c7" }}
                  iconType="circle"
                />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-full w-full flex items-center justify-center text-cyber-muted text-xs">
              No candidates generated yet.
            </div>
          )}
        </div>
        <div className="mt-2 grid grid-cols-3 text-center text-xs font-mono">
          <div>
            <div className="text-cyber-muted uppercase tracking-wider text-[10px]">Generated</div>
            <div className="text-cyber-text text-lg font-bold">{fmtInt(noise.total_generated)}</div>
          </div>
          <div>
            <div className="text-cyber-muted uppercase tracking-wider text-[10px]">Filtered</div>
            <div className="text-slate-300 text-lg font-bold">{fmtInt(noise.filtered_404)}</div>
          </div>
          <div>
            <div className="text-cyber-muted uppercase tracking-wider text-[10px]">Actionable</div>
            <div className="text-emerald-400 text-lg font-bold">{fmtInt(noise.actionable)}</div>
          </div>
        </div>
      </SectionCard>

      <SectionCard title="Methodology" subtitle="How this number is derived from MongoDB">
        <p className="text-sm text-cyber-muted leading-relaxed">
          <span className="text-cyber-text font-medium">Noise Reduction</span> — total bucket
          candidates generated across <code className="text-cyber-accent">pipeline_scans.bucket_candidates</code> and{" "}
          <code className="text-cyber-accent">probe_scans.candidate_count</code>, minus the actionable
          HTTP 200/403 results actually persisted.
        </p>
      </SectionCard>
    </div>
  );
}

// ─── Summary ────────────────────────────────────────────────────────────

function SummaryTab() {
  const [data, setData] = useState<EvalSummary | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    fetchJson<EvalSummary>("/api/v2/evaluation/summary").then(setData).catch((e) => setErr(String(e)));
  }, []);

  if (err) return <ErrorState msg={err} />;
  if (!data) return <LoadingState />;

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
      <StatCard
        title="Ground Truth Size"
        value={data.ground_truth_size.toString()}
        sub="provisioned + non-existent entries"
        accent="text-cyan-300"
      />
      <StatCard
        title="Per-Stage Samples"
        value={data.per_stage_samples.toString()}
        sub="pipeline_stage_metrics collection"
        accent="text-emerald-400"
      />
      <StatCard
        title="Benchmark Status"
        value={data.benchmark_runs ? "Available" : "No data"}
        sub={data.latest_benchmark_at || "run `python -m evaluation.run` to populate"}
        accent={data.benchmark_runs ? "text-emerald-400" : "text-amber-300"}
      />
      <StatCard
        title="AI Audit Status"
        value={data.ai_audit_runs ? "Available" : "No data"}
        sub="Gemini triage vs human labels"
        accent={data.ai_audit_runs ? "text-emerald-400" : "text-amber-300"}
      />
      <StatCard
        title="Reliability Runs"
        value={data.reliability_runs ? "Available" : "No data"}
        sub="reproducibility + failure injection"
        accent={data.reliability_runs ? "text-emerald-400" : "text-amber-300"}
      />
    </div>
  );
}

// ─── Benchmark ──────────────────────────────────────────────────────────

function BenchmarkTab() {
  const [data, setData] = useState<BenchmarkReport | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    fetchJson<BenchmarkReport>("/api/v2/evaluation/benchmark").then(setData).catch((e) => setErr(String(e)));
  }, []);

  if (err) return <ErrorState msg={err} />;
  if (!data) return <LoadingState />;
  if (!data.available || !data.tools?.length) {
    return (
      <EmptyState
        hint="Run the baseline benchmark to populate this view."
        command="python -m evaluation.run --mode benchmark"
      />
    );
  }

  const rows = data.tools;
  const chartData = rows.map((r) => ({
    name: r.tool_name,
    findings: r.total_findings,
    runtime: r.runtime_seconds,
  }));

  return (
    <div className="space-y-5">
      <SectionCard title="Findings per tool" subtitle="Raw distinct bucket count + wall-clock runtime">
        <div className="h-[320px]">
          <ResponsiveContainer>
            <BarChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#24324d" />
              <XAxis dataKey="name" stroke="#8fa4c7" tick={{ fontSize: 11 }} />
              <YAxis yAxisId="l" stroke="#8fa4c7" tick={{ fontSize: 11 }} />
              <YAxis yAxisId="r" orientation="right" stroke="#8fa4c7" tick={{ fontSize: 11 }} unit="s" />
              <Tooltip {...tooltipStyle} />
              <Legend wrapperStyle={{ fontSize: 12, color: "#8fa4c7" }} />
              <Bar yAxisId="l" dataKey="findings" name="Findings" fill="#10b981" radius={[6, 6, 0, 0]} />
              <Bar yAxisId="r" dataKey="runtime" name="Runtime (s)" fill="#a78bfa" radius={[6, 6, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </SectionCard>

      <div className="rounded-xl border border-cyber-accent/30 bg-cyber-accent/5 p-4 flex items-start gap-3">
        <span className="flex-shrink-0 w-8 h-8 rounded-lg bg-cyber-accent/15 border border-cyber-accent/30 flex items-center justify-center text-cyber-accent">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="12" cy="12" r="10" />
            <line x1="12" y1="8" x2="12" y2="12" />
            <line x1="12" y1="16" x2="12.01" y2="16" />
          </svg>
        </span>
        <p className="text-sm text-cyber-text leading-relaxed">
          <span className="font-semibold text-cyber-accent">Enumeration performance is equivalent across tools.</span>{" "}
          Our tool&apos;s differentiation is in post-discovery analysis — content inspection, AI risk scoring,
          and Cloudflare bypass — capabilities absent from all baseline tools.
        </p>
      </div>

      <SectionCard
        title="Post-discovery capabilities"
        subtitle="What each tool does after enumerating buckets. Baselines stop at discovery; our pipeline continues with content triage, risk scoring, and executive reporting."
      >
        <div className="overflow-x-auto">
          <table className="w-full text-xs font-mono">
            <thead className="text-cyber-muted">
              <tr className="text-left border-b border-cyber-700/60">
                <th className="py-2 pr-4">Tool</th>
                <th
                  className="py-2 pr-4"
                  title="Count of dangerous files (.env, credentials, keys, backups, DB dumps) the tool surfaced from public buckets"
                >
                  Dangerous Files Found
                </th>
                <th className="py-2 pr-4" title="Produces a quantitative per-finding / per-scan risk score">
                  Risk Score
                </th>
                <th className="py-2 pr-4" title="Generates a stakeholder-ready executive summary of the scan">
                  Executive Summary
                </th>
                <th className="py-2 pr-4" title="Resolves origin IPs behind Cloudflare to reach hidden buckets">
                  Cloudflare Bypass
                </th>
                <th
                  className="py-2 pr-4"
                  title="Scrapes JavaScript bundles for embedded bucket names + API endpoints"
                >
                  JS Scraping
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.tool_name} className="border-b border-cyber-700/30">
                  <td className="py-2 pr-4 text-cyber-text font-semibold">{r.tool_name}</td>
                  <td className="py-2 pr-4">
                    {(r.dangerous_files_found ?? 0) > 0 ? (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-red-500/10 border border-red-500/30 text-red-300 font-semibold">
                        <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                          <path d="M12 9v4M12 17h.01" />
                          <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
                        </svg>
                        {r.dangerous_files_found}
                      </span>
                    ) : (
                      <span className="text-cyber-muted">0</span>
                    )}
                  </td>
                  <CapabilityCell has={r.has_risk_score} />
                  <CapabilityCell has={r.has_executive_summary} />
                  <CapabilityCell has={r.has_cloudflare_bypass} />
                  <CapabilityCell has={r.has_js_scraping} />
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </SectionCard>

      <SectionCard
        title="Per-tool precision / recall / F1"
        subtitle="Enumeration-quality metrics against the registered ground truth. These numbers are expected to be close across tools — see the capabilities table above for what actually differentiates them."
      >
        <div className="overflow-x-auto">
          <table className="w-full text-xs font-mono">
            <thead className="text-cyber-muted">
              <tr className="text-left border-b border-cyber-700/60">
                <th className="py-2 pr-4">Tool</th>
                <th className="py-2 pr-4">Findings</th>
                <th className="py-2 pr-4">Runtime</th>
                <th className="py-2 pr-4">Precision</th>
                <th className="py-2 pr-4">Recall</th>
                <th className="py-2 pr-4">F1</th>
                <th
                  className="py-2 pr-4"
                  title="Tool performs AI-based risk / content analysis on discovered buckets"
                >
                  AI Analysis
                </th>
                <th className="py-2 pr-4">Binary</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.tool_name} className="border-b border-cyber-700/30">
                  <td className="py-2 pr-4 text-cyber-text font-semibold">{r.tool_name}</td>
                  <td className="py-2 pr-4">{r.total_findings}</td>
                  <td className="py-2 pr-4">{r.runtime_seconds.toFixed(1)}s</td>
                  <td className="py-2 pr-4 text-emerald-400">
                    {r.precision != null ? fmtPct(r.precision) : "—"}
                  </td>
                  <td className="py-2 pr-4 text-cyan-300">
                    {r.recall != null ? fmtPct(r.recall) : "—"}
                  </td>
                  <td className="py-2 pr-4 text-amber-300">
                    {r.f1 != null ? fmtPct(r.f1) : "—"}
                  </td>
                  <td className="py-2 pr-4">
                    {r.has_ai_analysis ? (
                      <span
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-cyber-accent/10 border border-cyber-accent/30 text-cyber-accent font-semibold"
                        title="Invokes Gemini for per-bucket risk / content triage"
                      >
                        <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round">
                          <polyline points="20 6 9 17 4 12" />
                        </svg>
                        Yes
                      </span>
                    ) : (
                      <span
                        className="inline-flex items-center gap-1 text-cyber-muted"
                        title="No AI analysis — DNS / HTTP-only tool"
                      >
                        <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                          <line x1="5" y1="12" x2="19" y2="12" />
                        </svg>
                        No
                      </span>
                    )}
                  </td>
                  <td className="py-2 pr-4">
                    {r.binary_available === false ? (
                      <span className="text-red-400">missing</span>
                    ) : (
                      <span className="text-emerald-400">ok</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </SectionCard>

      {data.jaccard_matrix && <JaccardMatrix matrix={data.jaccard_matrix} />}
    </div>
  );
}

function CapabilityCell({ has }: { has?: boolean }) {
  return (
    <td className="py-2 pr-4">
      {has ? (
        <span
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-semibold"
          title="Supported by this tool"
        >
          <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round">
            <polyline points="20 6 9 17 4 12" />
          </svg>
          Yes
        </span>
      ) : (
        <span
          className="inline-flex items-center gap-1 text-cyber-muted"
          title="Not supported"
        >
          <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
            <line x1="18" y1="6" x2="6" y2="18" />
            <line x1="6" y1="6" x2="18" y2="18" />
          </svg>
          No
        </span>
      )}
    </td>
  );
}

function JaccardMatrix({ matrix }: { matrix: Record<string, Record<string, number>> }) {
  const tools = Object.keys(matrix);
  if (tools.length === 0) return null;
  return (
    <SectionCard title="Finding overlap (Jaccard)" subtitle="1.0 = identical finding sets, 0.0 = disjoint">
      <div className="overflow-x-auto">
        <table className="text-xs font-mono">
          <thead>
            <tr>
              <th className="py-1 pr-3" />
              {tools.map((t) => (
                <th key={t} className="py-1 px-2 text-cyber-muted">{t}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {tools.map((row) => (
              <tr key={row}>
                <th className="py-1 pr-3 text-cyber-muted text-left">{row}</th>
                {tools.map((col) => {
                  const v = matrix[row]?.[col] ?? 0;
                  const opacity = Math.max(0.1, v);
                  return (
                    <td
                      key={col}
                      className="py-1 px-2 text-center"
                      style={{ backgroundColor: `rgba(16,185,129,${opacity})` }}
                      title={`${row}↔${col}: ${v.toFixed(3)}`}
                    >
                      {v.toFixed(2)}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </SectionCard>
  );
}

// ─── Per-Stage ──────────────────────────────────────────────────────────

function PerStageTab() {
  const [data, setData] = useState<PerStageReport | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    fetchJson<PerStageReport>("/api/v2/evaluation/per-stage").then(setData).catch((e) => setErr(String(e)));
  }, []);

  if (err) return <ErrorState msg={err} />;
  if (!data) return <LoadingState />;
  if (!data.available || data.stages.length === 0) {
    return (
      <EmptyState
        hint="Run the instrumented pipeline to populate per-stage metrics."
        command="python -m evaluation.run --with-per-stage"
      />
    );
  }

  // Exclude not-measured stages AND stages whose primary metric is tokens
  // saved (ai_triage) — plotting 0s for them implies failure when the real
  // meaning is "P/R not applicable" or "not exercised in this harness".
  const chartData = data.stages
    .filter((s) => !s.not_measured && !(typeof s.tokens_saved_ratio === "number" && s.tokens_saved_ratio > 0))
    .map((s) => ({
      stage: s.slug,
      precision: s.avg_precision,
      recall: s.avg_recall,
    }));

  return (
    <div className="space-y-5">
      {data.overall?.available && (
        <SectionCard
          title="Overall classification"
          subtitle="Same confusion matrix as Overview — probe_scans vs ground_truth_buckets"
        >
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs font-mono">
            <OverallStat label="Precision" value={fmtPct(data.overall.precision ?? 0)} tone="text-emerald-400" />
            <OverallStat label="Recall" value={fmtPct(data.overall.recall ?? 0)} tone="text-cyan-300" />
            <OverallStat label="F1" value={fmtPct(data.overall.f1 ?? 0)} tone="text-amber-300" />
            <OverallStat label="Specificity" value={fmtPct(data.overall.specificity ?? 0)} tone="text-violet-300" />
            <OverallStat
              label="TP / FP / TN / FN"
              value={`${data.overall.confusion?.tp ?? 0} / ${data.overall.confusion?.fp ?? 0} / ${data.overall.confusion?.tn ?? 0} / ${data.overall.confusion?.fn ?? 0}`}
              tone="text-cyber-text"
            />
          </div>
        </SectionCard>
      )}
      <SectionCard title="Stage precision & recall" subtitle={`${data.total_runs} pipeline runs aggregated`}>
        <div className="h-[320px]">
          <ResponsiveContainer>
            <LineChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#24324d" />
              <XAxis dataKey="stage" stroke="#8fa4c7" tick={{ fontSize: 11 }} />
              <YAxis stroke="#8fa4c7" tick={{ fontSize: 11 }} domain={[0, 1]} tickFormatter={fmtPct} />
              <Tooltip {...tooltipStyle} formatter={(v: unknown) => fmtPct(toNum(v))} />
              <Legend wrapperStyle={{ fontSize: 12, color: "#8fa4c7" }} />
              <Line type="monotone" dataKey="precision" stroke="#10b981" strokeWidth={2.5} dot={{ r: 4 }} />
              <Line type="monotone" dataKey="recall" stroke="#a78bfa" strokeWidth={2.5} dot={{ r: 4 }} />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </SectionCard>

      <SectionCard title="Stage runtime (avg)" subtitle="Per-stage wall-clock in milliseconds (not-measured stages excluded)">
        <div className="h-[280px]">
          <ResponsiveContainer>
            <BarChart data={data.stages.filter((s) => !s.not_measured)}>
              <CartesianGrid strokeDasharray="3 3" stroke="#24324d" />
              <XAxis dataKey="slug" stroke="#8fa4c7" tick={{ fontSize: 11 }} />
              <YAxis stroke="#8fa4c7" tick={{ fontSize: 11 }} unit="ms" />
              <Tooltip {...tooltipStyle} formatter={(v: unknown) => fmtMs(toNum(v))} />
              <Bar dataKey="avg_runtime_ms" fill="#f59e0b" radius={[6, 6, 0, 0]}>
                {data.stages.map((_, i) => (
                  <Cell key={i} fill={["#10b981", "#14b8a6", "#3b82f6", "#8b5cf6", "#f59e0b", "#ef4444", "#ec4899"][i % 7]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </SectionCard>

      <SectionCard title="Raw per-stage table" subtitle="Latest recorded run">
        <div className="overflow-x-auto">
          <table className="w-full text-xs font-mono">
            <thead className="text-cyber-muted">
              <tr className="text-left border-b border-cyber-700/60">
                <th className="py-2 pr-4">#</th>
                <th className="py-2 pr-4">Stage</th>
                <th className="py-2 pr-4">Runs</th>
                <th className="py-2 pr-4">Precision</th>
                <th className="py-2 pr-4">Recall</th>
                <th
                  className="py-2 pr-4"
                  title="95th-percentile runtime across observed runs (hover a cell for P50/P99)"
                >
                  P95 Runtime
                </th>
                <th className="py-2 pr-4" title="AI-triage only: ratio of probes filtered before Gemini was invoked">Tokens Saved</th>
              </tr>
            </thead>
            <tbody>
              {data.stages.map((s) => {
                const dash = <span className="text-cyber-muted" title={s.reason ?? undefined}>—</span>;
                const hasTokensSaved =
                  typeof s.tokens_saved_ratio === "number" && s.tokens_saved_ratio > 0;
                // For stages whose primary metric is tokens saved (ai_triage),
                // precision/recall are not applicable — show "—" instead of 0%.
                const pRNotApplicable = hasTokensSaved && !s.not_measured;
                const tokensCell = hasTokensSaved ? (
                  <span
                    className="text-violet-300"
                    title={
                      typeof s.missed_recall_estimate === "number"
                        ? `Missed recall: ${fmtPct(s.missed_recall_estimate)}`
                        : undefined
                    }
                  >
                    {fmtPct(s.tokens_saved_ratio!)}
                  </span>
                ) : (
                  <span className="text-cyber-muted">—</span>
                );
                return (
                  <tr key={s.slug} className="border-b border-cyber-700/30">
                    <td className="py-2 pr-4">{s.stage_id}</td>
                    <td className="py-2 pr-4 text-cyber-text font-semibold">
                      <div>
                        {s.slug}
                        {s.not_measured && (
                          <span
                            className="ml-2 text-[10px] uppercase tracking-wider text-cyber-muted border border-cyber-700/60 rounded px-1.5 py-0.5"
                            title={s.reason ?? undefined}
                          >
                            not measured
                          </span>
                        )}
                      </div>
                      {pRNotApplicable && (
                        <div className="text-[10px] font-normal text-cyber-muted mt-0.5">
                          metric: tokens saved
                        </div>
                      )}
                    </td>
                    <td className="py-2 pr-4">{s.runs_observed}</td>
                    <td className="py-2 pr-4 text-emerald-400">
                      {s.not_measured || pRNotApplicable ? dash : fmtPct(s.avg_precision)}
                    </td>
                    <td className="py-2 pr-4 text-cyan-300">
                      {s.not_measured || pRNotApplicable ? dash : fmtPct(s.avg_recall)}
                    </td>
                    <td
                      className="py-2 pr-4 text-amber-300"
                      title={
                        s.not_measured
                          ? (s.reason ?? undefined)
                          : `P50 ${fmtMs(s.p50_runtime_ms ?? s.avg_runtime_ms)} · P99 ${fmtMs(s.p99_runtime_ms ?? s.avg_runtime_ms)} · avg ${fmtMs(s.avg_runtime_ms)}`
                      }
                    >
                      {s.not_measured
                        ? dash
                        : fmtMs(s.p95_runtime_ms ?? s.avg_runtime_ms)}
                    </td>
                    <td className="py-2 pr-4">{tokensCell}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </SectionCard>
    </div>
  );
}

// ─── Methodology ────────────────────────────────────────────────────────

function MethodologyTab() {
  const [data, setData] = useState<Methodology | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    fetchJson<Methodology>("/api/v2/evaluation/methodology").then(setData).catch((e) => setErr(String(e)));
  }, []);

  if (err) return <ErrorState msg={err} />;
  if (!data) return <LoadingState />;

  return (
    <div className="space-y-5">
      <SectionCard title="True-positive definition" subtitle="How we score findings against ground truth">
        <p className="text-sm text-cyber-text leading-relaxed">{data.tp_definition}</p>
      </SectionCard>

      <SectionCard title="Statistical methods" subtitle="Where each method is applied">
        <ul className="space-y-3">
          {data.statistical_methods.map((m) => (
            <li key={m.name} className="text-sm">
              <div className="text-cyber-accent font-semibold">{m.name}</div>
              <div className="text-cyber-muted text-xs">
                Used for: {m.used_for.join(", ")}
                {m.alpha && ` · α=${m.alpha}`}
                {m.interpretation && ` · ${m.interpretation}`}
              </div>
            </li>
          ))}
        </ul>
      </SectionCard>

      <SectionCard title="Baseline tools" subtitle="Each invoked via adapters under evaluation/baselines/">
        <ul className="grid grid-cols-1 md:grid-cols-2 gap-2 text-sm">
          {data.baselines.map((b) => (
            <li key={b.name} className="flex justify-between border border-cyber-700/60 rounded px-3 py-1.5">
              <span className="text-cyber-text font-mono">{b.name}</span>
              <span className="text-cyber-muted text-xs">{b.mode}</span>
            </li>
          ))}
        </ul>
      </SectionCard>

      <SectionCard title="Threats to validity" subtitle="What these numbers do not prove">
        <ul className="list-disc pl-5 space-y-2 text-sm text-cyber-muted">
          {data.threats_to_validity.map((t) => (
            <li key={t}>{t}</li>
          ))}
        </ul>
      </SectionCard>
    </div>
  );
}

// ─── Building blocks ───────────────────────────────────────────────────

function OverallStat({ label, value, tone }: { label: string; value: string; tone: string }) {
  return (
    <div className="rounded border border-cyber-700/60 bg-cyber-950/40 px-3 py-2">
      <div className="text-[10px] uppercase tracking-widest text-cyber-muted">{label}</div>
      <div className={`text-lg font-bold mt-0.5 ${tone}`}>{value}</div>
    </div>
  );
}

function StatCard({ title, value, sub, accent }: { title: string; value: string; sub: string; accent: string }) {
  return (
    <div className="rounded-xl border border-cyber-700 bg-cyber-900/70 p-5">
      <div className="text-[11px] uppercase tracking-widest text-cyber-muted">{title}</div>
      <div className={`text-3xl font-bold font-mono mt-1 ${accent}`}>{value}</div>
      <div className="text-xs text-cyber-muted mt-1">{sub}</div>
    </div>
  );
}

function SectionCard({ title, subtitle, children }: { title: string; subtitle?: string; children: React.ReactNode }) {
  return (
    <div className="rounded-xl border border-cyber-700 bg-cyber-900/70 p-5">
      <div className="mb-4">
        <h3 className="text-base font-semibold text-cyber-text">{title}</h3>
        {subtitle && <p className="text-xs text-cyber-muted mt-0.5">{subtitle}</p>}
      </div>
      {children}
    </div>
  );
}

function LoadingState() {
  return (
    <div className="rounded-xl border border-cyber-700 bg-cyber-900/70 p-10 flex items-center justify-center gap-3 text-cyber-muted text-sm">
      <div className="w-4 h-4 border-2 border-cyber-accent border-t-transparent rounded-full animate-spin" />
      Loading evaluation metrics…
    </div>
  );
}

function ErrorState({ msg }: { msg: string }) {
  return (
    <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-5 text-red-300 text-sm font-mono break-all">
      {msg}
    </div>
  );
}

function EmptyState({ hint, command }: { hint: string; command: string }) {
  return (
    <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-6 space-y-3">
      <p className="text-amber-200 text-sm">{hint}</p>
      <code className="block text-xs text-amber-100 bg-black/40 rounded px-3 py-2 font-mono">{command}</code>
    </div>
  );
}
