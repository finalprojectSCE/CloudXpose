import React, { useMemo, useState } from "react";
import BucketRegionMap from "./BucketRegionMap";
import ReportDownloadButton from "./ReportDownloadButton";
import ViewInBrowserButton from "./ViewInBrowserButton";
import type { DiscoveredBucket, ExecutionMetrics, ReconRecord, ScanResult } from "../types";

type ResultsDashboardProps = {
  result: ScanResult;
  onStartNewScan: () => void;
};

type ResultTab = "overview" | "findings" | "misses";

const AlertTriangleIcon = ({ className }: { className?: string }) => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    className={className}
  >
    <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
    <line x1="12" y1="9" x2="12" y2="13"></line>
    <line x1="12" y1="17" x2="12.01" y2="17"></line>
  </svg>
);

const CheckCircleIcon = ({ className }: { className?: string }) => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    className={className}
  >
    <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path>
    <polyline points="22 4 12 14.01 9 11.01"></polyline>
  </svg>
);

const BrainIcon = ({ className }: { className?: string }) => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    className={className}
  >
    <path d="M9.5 2A2.5 2.5 0 0 1 12 4.5v15a2.5 2.5 0 0 1-4.96.44 2.5 2.5 0 0 1-2.96-3.08 3 3 0 0 1-.34-5.58 2.5 2.5 0 0 1 1.32-4.24 2.5 2.5 0 0 1 1.98-3A2.5 2.5 0 0 1 9.5 2Z"></path>
    <path d="M14.5 2A2.5 2.5 0 0 0 12 4.5v15a2.5 2.5 0 0 0 4.96.44 2.5 2.5 0 0 0 2.96-3.08 3 3 0 0 0 .34-5.58 2.5 2.5 0 0 0-1.32-4.24 2.5 2.5 0 0 0-1.98-3A2.5 2.5 0 0 0 14.5 2Z"></path>
  </svg>
);

const SettingsIcon = ({ className }: { className?: string }) => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    className={className}
  >
    <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.09a2 2 0 0 1-1-1.74v-.47a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.39a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" />
    <circle cx="12" cy="12" r="3" />
  </svg>
);

const getRiskDetails = (score: number) => {
  if (score < 30) {
    return {
      color: "text-green-400 border-green-500/50 bg-green-500/10",
      label: "LOW RISK",
      message: "No critical exposed assets detected. Naming conventions appear standard and secure.",
      icon: CheckCircleIcon,
    };
  }
  if (score < 70) {
    return {
      color: "text-yellow-400 border-yellow-500/50 bg-yellow-500/10",
      label: "MEDIUM RISK",
      message: "Potential naming pattern leaks detected. Some inferred buckets are accessible but empty.",
      icon: AlertTriangleIcon,
    };
  }
  return {
    color: "text-red-500 border-red-500/50 bg-red-500/10",
    label: "CRITICAL RISK",
    message: "High-probability hidden assets discovered. GenAI successfully predicted exposed internal storage.",
    icon: AlertTriangleIcon,
  };
};

const ReconResultsTable = ({ records }: { records: ReconRecord[] }) => (
  <div className="w-full bg-cyber-900 rounded-lg border border-cyber-700/50 overflow-hidden shadow-xl">
    <div className="px-6 py-4 border-b border-cyber-700/50 bg-cyber-800/30">
      <h3 className="text-lg font-bold text-cyber-text">Recon Results ({records.length})</h3>
    </div>
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm text-cyber-muted font-mono">
        <thead className="bg-cyber-900 text-xs uppercase font-bold tracking-wider text-cyber-700 border-b border-cyber-700">
          <tr>
            <th className="px-6 py-4">Subdomain</th>
            <th className="px-6 py-4">Record</th>
            <th className="px-6 py-4">Value / Target</th>
            <th className="px-6 py-4">Cloud</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-cyber-700/30">
          {records.map((rec, idx) => (
            <tr key={`${rec.subdomain}-${idx}`} className="hover:bg-cyber-800/20 transition-colors">
              <td className="px-6 py-4 text-cyber-text font-medium">{rec.subdomain}</td>
              <td className="px-6 py-4">{rec.recordType}</td>
              <td className="px-6 py-4 text-cyber-text break-all">{rec.value || "—"}</td>
              <td className="px-6 py-4">{rec.provider || "None"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  </div>
);

const BucketsTable = ({ buckets }: { buckets: DiscoveredBucket[] }) => (
  <div className="w-full bg-cyber-900 rounded-lg border border-cyber-700/50 overflow-hidden shadow-xl">
    <div className="px-6 py-4 border-b border-cyber-700/50 bg-cyber-800/30">
      <h3 className="text-lg font-bold text-cyber-text">Discovered Buckets ({buckets.length})</h3>
    </div>
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm text-cyber-muted font-mono">
        <thead className="bg-cyber-900 text-xs uppercase font-bold tracking-wider text-cyber-700 border-b border-cyber-700">
          <tr>
            <th className="px-6 py-4">Status</th>
            <th className="px-6 py-4">Bucket</th>
            <th className="px-6 py-4">Severity</th>
            <th className="px-6 py-4">HTTP</th>
            <th className="px-6 py-4">Findings</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-cyber-700/30">
          {buckets.map((bucket) => (
            <tr key={bucket.id} className="hover:bg-cyber-800/20 transition-colors">
              <td className="px-6 py-4">{bucket.status}</td>
              <td className="px-6 py-4 text-cyber-text font-medium">
                <div className="flex items-center gap-2">
                  <span className="truncate">{bucket.name}</span>
                  <ViewInBrowserButton
                    bucketName={bucket.name}
                    status={bucket.status}
                    httpStatus={bucket.httpStatus}
                    variant="iconOnly"
                  />
                </div>
              </td>
              <td className="px-6 py-4">{bucket.severity}</td>
              <td className="px-6 py-4">{bucket.httpStatus}</td>
              <td className="px-6 py-4">{bucket.findings || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  </div>
);

export default function ResultsDashboard({ result, onStartNewScan }: ResultsDashboardProps) {
  const risk = getRiskDetails(result.riskScore);
  const RiskIcon = risk.icon;
  const [activeTab, setActiveTab] = useState<ResultTab>("overview");

  const criticalFindings = useMemo(
    () =>
      result.buckets.filter(
        (bucket) =>
          bucket.severity === "CRITICAL" || bucket.severity === "HIGH" || bucket.has_sensitive_data
      ),
    [result.buckets]
  );

  const misses = result.missesAndErrors || [];

  return (
    <div className="p-8 max-w-7xl mx-auto space-y-8 animate-fade-in">
      <div className="flex justify-between items-end border-b border-cyber-700 pb-4">
        <div>
          <h2 className="text-3xl font-bold text-white flex items-center gap-3">
            Scan Results: <span className="text-cyber-accent font-mono">{result.domain}</span>
          </h2>
          <p className="text-cyber-muted mt-1">Deterministic OSINT pipeline output</p>
        </div>
        <div className="flex items-center gap-3">
          <ReportDownloadButton
            markdown={result.executiveSummaryMarkdown || result.aiAnalysis}
            domain={result.domain}
            label="Download Report"
          />
          <button onClick={onStartNewScan} className="text-sm text-cyber-muted hover:text-white underline">
            Start New Scan
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="bg-cyber-800/40 border border-cyber-700 rounded-xl p-6 flex flex-col items-center justify-center relative overflow-hidden">
          <div className={`absolute inset-0 opacity-10 ${risk.color.split(" ")[2]}`}></div>
          <span className="text-cyber-muted text-sm font-bold tracking-widest mb-2">RISK SCORE</span>
          <div className={`text-6xl font-bold font-mono ${risk.color.split(" ")[0]}`}>{result.riskScore}/100</div>
        </div>

        <div className="bg-cyber-800/40 border border-cyber-700 rounded-xl p-6 flex flex-col justify-center space-y-4">
          <div className="flex justify-between items-center">
            <span className="text-cyber-muted">Subdomains Found</span>
            <span className="text-white font-mono text-xl">{result.subdomainsFound}</span>
          </div>
          <div className="flex justify-between items-center">
            <span className="text-cyber-muted">Generated Payloads</span>
            <span className="text-white font-mono text-xl">{result.generatedBuckets}</span>
          </div>
          <div className="flex justify-between items-center">
            <span className="text-cyber-muted">Generation Source</span>
            <span className="text-cyber-accent font-mono text-sm">
              {result.generationSource === "ai" ? "AI" : "DIC"}
            </span>
          </div>
        </div>

        <div className={`rounded-xl p-6 border flex flex-col justify-center ${risk.color}`}>
          <div className="flex items-center gap-3 mb-2">
            <RiskIcon className="w-6 h-6" />
            <span className="font-bold text-lg">{risk.label}</span>
          </div>
          <p className="text-sm opacity-90 leading-relaxed font-medium">{risk.message}</p>
        </div>
      </div>

      <div className="flex gap-2 border-b border-cyber-700 pb-3">
        {(["overview", "findings", "misses"] as const).map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            className={`px-4 py-2 rounded text-sm font-semibold ${
              activeTab === tab ? "bg-cyber-accent text-cyber-900" : "bg-cyber-800 text-cyber-muted"
            }`}
          >
            {tab === "overview" ? "Overview" : tab === "findings" ? "Critical Findings" : "404 / Misses"}
          </button>
        ))}
      </div>

      {activeTab === "overview" && (
        <div className="space-y-6">
          <ReconResultsTable records={result.reconRecords} />
          <BucketRegionMap buckets={result.buckets} />
          <div className="bg-cyber-800/60 border border-cyber-700 rounded-xl p-8 shadow-lg relative">
            <div className="flex items-center justify-between gap-3 mb-4">
              <div className="flex items-center gap-3">
                <BrainIcon className="w-6 h-6 text-purple-400" />
                <h3 className="text-xl font-bold text-white">Final Reporting</h3>
              </div>
              <ReportDownloadButton
                markdown={result.executiveSummaryMarkdown || result.aiAnalysis}
                domain={result.domain}
                label="Download"
              />
            </div>
            <div className="bg-cyber-900/50 rounded-lg p-6 border border-cyber-700/50 font-mono text-sm text-cyber-text leading-7 whitespace-pre-line">
              {result.aiAnalysis}
            </div>
          </div>
        </div>
      )}

      {activeTab === "findings" && (
        <div className="space-y-6">
          <div className="bg-cyber-800/60 border border-cyber-700 rounded-xl p-6">
            <h3 className="text-xl font-bold text-white mb-4">Critical / High Findings</h3>
            {criticalFindings.length === 0 ? (
              <p className="text-cyber-muted">No critical findings in this run.</p>
            ) : (
              <div className="space-y-3">
                {criticalFindings.map((finding) => (
                  <div key={finding.id} className="rounded-lg border border-red-500/30 bg-red-500/10 p-4">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-red-300 font-mono break-all">{finding.name}</span>
                      <ViewInBrowserButton
                        bucketName={finding.name}
                        status={finding.status}
                        httpStatus={finding.httpStatus}
                        variant="compact"
                      />
                    </div>
                    <div className="text-cyber-muted text-xs mt-1">
                      Severity: {finding.severity} • HTTP {finding.httpStatus}
                    </div>
                    <div className="text-cyber-text text-sm mt-2">{finding.findings || "No extra finding details."}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
          <BucketsTable buckets={result.buckets} />
        </div>
      )}

      {activeTab === "misses" && (
        <div className="bg-cyber-800/60 border border-cyber-700 rounded-xl p-6">
          <h3 className="text-xl font-bold text-white mb-4">Misses and 404-style Responses</h3>
          {misses.length === 0 ? (
            <p className="text-cyber-muted">No misses captured for this scan.</p>
          ) : (
            <div className="space-y-3">
              {misses.map((miss, idx) => (
                <details key={`${miss.bucket}-${idx}`} className="rounded border border-cyber-700/60 bg-cyber-900/40 p-3">
                  <summary className="cursor-pointer text-cyber-text font-mono">
                    {miss.bucket} • HTTP {miss.http_status} • {miss.status}
                  </summary>
                  <div className="text-cyber-muted text-sm mt-3">
                    <p>Discovery Source: {miss.discoverySource}</p>
                    <p>Reason: {miss.reason}</p>
                  </div>
                </details>
              ))}
            </div>
          )}
        </div>
      )}

      {result.executionMetrics && (
        <div className="bg-cyber-800/60 border border-cyber-700 rounded-xl p-8 shadow-lg relative">
          <div className="flex items-center gap-3 mb-5">
            <SettingsIcon className="w-6 h-6 text-cyan-400" />
            <h3 className="text-xl font-bold text-white">Execution Timeline</h3>
            {result.executionMetrics.total_runtime != null && (
              <span className="ml-auto text-sm font-mono text-cyber-accent">
                Total: {result.executionMetrics.total_runtime.toFixed(2)}s
              </span>
            )}
          </div>
          <div className="space-y-2">
            {([
              ["stage_1", "Stage 1", "DNS Enumeration + Chaos", "bg-emerald-500"],
              ["stage_2", "Stage 2", "Favicon → Origin IPs", "bg-teal-500"],
              ["stage_3", "Stage 3", "Passive DNS + Permutations", "bg-blue-500"],
              ["stage_4", "Stage 4", "Fuzzing + JS Scraping", "bg-violet-500"],
              ["stage_5", "Stage 5", "DNS Resolution + CNAME Hunting", "bg-amber-500"],
              ["stage_6", "Stage 6", "S3 Probing + Origin SNI", "bg-red-500"],
              ["stage_7", "Stage 7", "Hybrid Risk Analysis", "bg-pink-500"],
            ] as const).map(([key, label, desc, color]) => {
              const val = result.executionMetrics?.[key as keyof ExecutionMetrics];
              const total = result.executionMetrics?.total_runtime || 1;
              const pct = val != null ? Math.min(100, (val / total) * 100) : 0;
              return (
                <div key={key} className="flex items-center gap-3">
                  <div className="w-40 flex-shrink-0">
                    <span className="text-xs font-bold text-white">{label}</span>
                    <span className="text-[10px] text-cyber-muted ml-1.5">{desc}</span>
                  </div>
                  <div className="flex-1 h-3 bg-cyber-900/60 rounded-full overflow-hidden border border-cyber-700/40">
                    {val != null ? (
                      <div
                        className={`h-full ${color} rounded-full transition-all duration-700`}
                        style={{ width: `${Math.max(pct, 2)}%` }}
                      />
                    ) : (
                      <div className="h-full w-full bg-cyber-700/20 flex items-center justify-center">
                        <span className="text-[9px] text-cyber-muted/50">SKIPPED</span>
                      </div>
                    )}
                  </div>
                  <span className="w-16 text-right text-xs font-mono text-cyber-muted">
                    {val != null ? `${val.toFixed(2)}s` : "—"}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
