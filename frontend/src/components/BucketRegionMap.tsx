import React, { useMemo, useRef, useState } from "react";
import {
  ComposableMap,
  Sphere,
  Graticule,
  Geographies,
  Geography,
  Marker,
  Line,
} from "react-simple-maps";
import { AWS_REGION_COORDS } from "../utils/awsRegionsCoords";

export type RegionBucket = {
  name: string;
  aws_region?: string;
  status?: string;
  severity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  provider?: string;
  has_sensitive_data?: boolean;
  sampled_files_count?: number;
  findings?: string | null;
  http_status?: number;
};

const geoUrl =
  "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json";

const PALETTE = {
  exposed: "#EF4444",   // red
  medium: "#F59E0B",    // orange
  forbidden: "#3B82F6", // blue
  unknown: "#6B7280",   // gray
  low: "#22C55E",       // green
};

const TOOLTIP_OFFSET_X = 14;
const TOOLTIP_OFFSET_Y = 14;
const TOOLTIP_FLIP_THRESHOLD = 130;
const TOOLTIP_MAX_WIDTH = 320;

type TooltipPos = { x: number; y: number; flipBelow: boolean };

function normalizeStatus(s?: string): "EXPOSED" | "FORBIDDEN" | "SECURE" | "NOT_FOUND" | "UNKNOWN" {
  const v = (s || "").toUpperCase();
  if (v === "EXPOSED") return "EXPOSED";
  if (v === "ACCESS_DENIED" || v === "FORBIDDEN") return "FORBIDDEN";
  if (v === "SECURE") return "SECURE";
  if (v === "NOT_FOUND") return "NOT_FOUND";
  return "UNKNOWN";
}

function statusLabel(s?: string): string {
  const ns = normalizeStatus(s);
  if (ns === "FORBIDDEN") return "Forbidden";
  if (ns === "EXPOSED") return "Exposed";
  if (ns === "SECURE") return "Secure";
  if (ns === "NOT_FOUND") return "Not Found";
  return s || "Unknown";
}

function bucketColor(b: RegionBucket): string {
  const ns = normalizeStatus(b.status);
  if (ns === "EXPOSED") return PALETTE.exposed;
  if (b.severity === "CRITICAL" || b.severity === "HIGH") return PALETTE.exposed;
  if (b.severity === "MEDIUM") return PALETTE.medium;
  if (ns === "FORBIDDEN") return PALETTE.forbidden;
  if (b.severity === "LOW" || ns === "SECURE") return PALETTE.low;
  return PALETTE.unknown;
}

// Pick the most-severe color across a region's buckets so the marker
// reflects the worst exposure in that region.
function regionColor(buckets: RegionBucket[]): string {
  if (buckets.some((b) => normalizeStatus(b.status) === "EXPOSED")) return PALETTE.exposed;
  if (buckets.some((b) => b.severity === "CRITICAL" || b.severity === "HIGH")) return PALETTE.exposed;
  if (buckets.some((b) => b.severity === "MEDIUM")) return PALETTE.medium;
  if (buckets.some((b) => normalizeStatus(b.status) === "FORBIDDEN")) return PALETTE.forbidden;
  if (buckets.some((b) => b.severity === "LOW" || normalizeStatus(b.status) === "SECURE")) return PALETTE.low;
  return PALETTE.unknown;
}

function recommendedAction(b: RegionBucket): string {
  const ns = normalizeStatus(b.status);
  const sev = b.severity;
  if (ns === "EXPOSED" || sev === "CRITICAL" || sev === "HIGH") {
    return "Block public access, review the bucket policy, and verify IAM permissions.";
  }
  if (sev === "MEDIUM") {
    return "Review object ACLs and bucket policy for partial exposure or sensitive data.";
  }
  if (ns === "FORBIDDEN") {
    return "Confirm the bucket should remain private and audit policy for over-restrictive deny rules.";
  }
  if (ns === "NOT_FOUND" || ns === "UNKNOWN") {
    return "No public listing detected — keep monitoring in case the candidate is re-registered.";
  }
  return "No immediate action required — keep monitoring.";
}

function evidenceText(b: RegionBucket): string {
  if (b.findings) return b.findings;
  const parts: string[] = [];
  if (typeof b.http_status === "number" && b.http_status > 0) parts.push(`HTTP ${b.http_status}`);
  if (b.has_sensitive_data) parts.push("Sensitive data detected");
  if ((b.sampled_files_count ?? 0) > 0) parts.push(`${b.sampled_files_count} sampled files`);
  return parts.length ? parts.join(" · ") : "No evidence captured.";
}

export default function BucketRegionMap({ buckets }: { buckets: RegionBucket[] }) {
  const wrapperRef = useRef<HTMLDivElement>(null);
  const [hoverBucket, setHoverBucket] = useState<RegionBucket | null>(null);
  const [tooltipPos, setTooltipPos] = useState<TooltipPos | null>(null);
  const [selectedRegion, setSelectedRegion] = useState<string | null>(null);
  const [selectedBucket, setSelectedBucket] = useState<RegionBucket | null>(null);

  const plotted = useMemo(
    () => buckets.filter((b) => b.aws_region && AWS_REGION_COORDS[b.aws_region!]),
    [buckets]
  );

  // Group plotted buckets by region for one marker per region with a count badge.
  const byRegion = useMemo(() => {
    const m = new Map<string, RegionBucket[]>();
    for (const b of plotted) {
      const list = m.get(b.aws_region!);
      if (list) list.push(b);
      else m.set(b.aws_region!, [b]);
    }
    return m;
  }, [plotted]);

  const empty = buckets.length === 0;

  // KPIs derived from the supplied data only — no demo values.
  const totalBuckets = buckets.length;
  const exposedBuckets = buckets.filter((b) => normalizeStatus(b.status) === "EXPOSED").length;
  const highRiskFindings = buckets.filter(
    (b) => b.severity === "CRITICAL" || b.severity === "HIGH"
  ).length;
  const regionsDetected = new Set(
    buckets.map((b) => b.aws_region).filter((r): r is string => Boolean(r))
  ).size;

  const selectedRegionBuckets = selectedRegion ? byRegion.get(selectedRegion) ?? [] : [];

  const computePosition = (e: React.MouseEvent): TooltipPos | null => {
    const wrapper = wrapperRef.current;
    if (!wrapper) return null;
    const rect = wrapper.getBoundingClientRect();
    const relX = e.clientX - rect.left;
    const relY = e.clientY - rect.top;
    const flipBelow = relY < TOOLTIP_FLIP_THRESHOLD;
    const maxX = Math.max(0, rect.width - TOOLTIP_MAX_WIDTH - 4);
    const clampedX = Math.min(Math.max(0, relX), maxX);
    return { x: clampedX, y: relY, flipBelow };
  };

  const handleMarkerEnter = (bucket: RegionBucket, e: React.MouseEvent) => {
    setHoverBucket(bucket);
    const pos = computePosition(e);
    if (pos) setTooltipPos(pos);
  };

  const handleMarkerMove = (e: React.MouseEvent) => {
    if (!hoverBucket) return;
    const pos = computePosition(e);
    if (pos) setTooltipPos(pos);
  };

  const handleMarkerLeave = () => {
    setHoverBucket(null);
    setTooltipPos(null);
  };

  const handleRegionClick = (region: string, regionBuckets: RegionBucket[]) => {
    setSelectedRegion(region);
    setSelectedBucket(regionBuckets.length === 1 ? regionBuckets[0] : null);
  };

  const handleClearSelection = () => {
    setSelectedRegion(null);
    setSelectedBucket(null);
  };

  const handlePickFromTable = (b: RegionBucket) => {
    if (b.aws_region && AWS_REGION_COORDS[b.aws_region]) {
      setSelectedRegion(b.aws_region);
    } else {
      setSelectedRegion(null);
    }
    setSelectedBucket(b);
  };

  return (
    <div className="rounded-xl border border-cyber-700 bg-cyber-900/70 p-5 space-y-4">
      {/* Title + subtitle */}
      <div>
        <h3 className="text-white font-semibold text-lg tracking-tight">Cloud Exposure Map</h3>
        <p className="text-xs text-cyber-muted mt-1">
          Visualizing discovered S3 buckets by region, exposure status, and risk severity.
        </p>
      </div>

      {/* OSINT pipeline context */}
      <div className="text-[11px] text-cyber-muted/70 font-mono tracking-wider flex flex-wrap items-center gap-x-2 gap-y-1">
        <span>Domain</span>
        <span className="text-cyber-muted/40">→</span>
        <span>Candidate Bucket</span>
        <span className="text-cyber-muted/40">→</span>
        <span>S3 Probe</span>
        <span className="text-cyber-muted/40">→</span>
        <span>Exposure Validation</span>
        <span className="text-cyber-muted/40">→</span>
        <span>Risk Score</span>
      </div>

      {/* KPI cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <KpiCard label="Total Buckets" value={totalBuckets} accent="text-cyber-text" />
        <KpiCard label="Exposed Buckets" value={exposedBuckets} accent="text-red-400" />
        <KpiCard label="High Risk Findings" value={highRiskFindings} accent="text-orange-300" />
        <KpiCard label="Regions Detected" value={regionsDetected} accent="text-cyan-300" />
      </div>

      {/* Map + side panel */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 rounded-lg border border-cyber-700/50 bg-cyber-900/40 p-3">
          <div ref={wrapperRef} className="relative">
            <ComposableMap projectionConfig={{ scale: 145 }} style={{ width: "100%", height: "auto" }}>
              <defs>
                <filter id="glow">
                  <feGaussianBlur stdDeviation="2.5" result="coloredBlur" />
                  <feMerge>
                    <feMergeNode in="coloredBlur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>
              <Sphere id="sphere" stroke="#27324a" strokeWidth={0.8} fill="#070b14" />
              <Graticule stroke="#141a2a" strokeWidth={0.3} />
              <Geographies geography={geoUrl}>
                {({ geographies }: { geographies: any[] }) =>
                  geographies.map((geo: any) => (
                    <Geography
                      key={geo.rsmKey}
                      geography={geo}
                      style={{
                        default: { fill: "#0f1626", stroke: "#303b52", strokeWidth: 0.35, outline: "none" },
                        hover: { fill: "#19263d", stroke: "#3e4f72", strokeWidth: 0.5, outline: "none" },
                        pressed: { fill: "#1f2d47", stroke: "#3e4f72", strokeWidth: 0.5, outline: "none" },
                      }}
                    />
                  ))
                }
              </Geographies>

              {/* Cyber-style link lines from control center to each region */}
              {Array.from(byRegion.entries()).map(([region, regionBuckets]) => {
                const [lon, lat] = AWS_REGION_COORDS[region];
                return (
                  <Line
                    key={`line-${region}`}
                    from={[35.2137, 31.7683]}
                    to={[lon, lat]}
                    stroke={regionColor(regionBuckets)}
                    strokeWidth={0.8}
                    strokeLinecap="round"
                    strokeOpacity={0.45}
                  />
                );
              })}

              {/* One marker per region with a count badge when grouped */}
              {Array.from(byRegion.entries()).map(([region, regionBuckets]) => {
                const [lon, lat] = AWS_REGION_COORDS[region];
                const color = regionColor(regionBuckets);
                const count = regionBuckets.length;
                const radius = count > 1 ? 10 : 6;
                const isSelected = selectedRegion === region;
                const tooltipBucket = regionBuckets.length === 1 ? regionBuckets[0] : null;
                return (
                  <Marker
                    key={`marker-${region}`}
                    coordinates={[lon, lat]}
                    onMouseEnter={(e: React.MouseEvent) =>
                      handleMarkerEnter(tooltipBucket ?? regionBuckets[0], e)
                    }
                    onMouseMove={(e: React.MouseEvent) => handleMarkerMove(e)}
                    onMouseLeave={handleMarkerLeave}
                    onClick={() => handleRegionClick(region, regionBuckets)}
                  >
                    <circle
                      r={radius}
                      fill={color}
                      stroke={isSelected ? "#facc15" : "#fff"}
                      strokeWidth={isSelected ? 2 : 1}
                      filter="url(#glow)"
                      style={{ cursor: "pointer" }}
                    />
                    {count > 1 && (
                      <text
                        textAnchor="middle"
                        dominantBaseline="central"
                        fontSize={9}
                        fontWeight="bold"
                        fill="#fff"
                        style={{ pointerEvents: "none" }}
                      >
                        {count}
                      </text>
                    )}
                  </Marker>
                );
              })}
            </ComposableMap>

            {/* Floating tooltip */}
            {hoverBucket && tooltipPos && (
              <FloatingTooltip
                bucket={hoverBucket}
                pos={tooltipPos}
                regionCount={
                  hoverBucket.aws_region
                    ? byRegion.get(hoverBucket.aws_region)?.length ?? 1
                    : 1
                }
              />
            )}
          </div>

          {/* Legend */}
          <div className="mt-3 flex flex-wrap gap-x-4 gap-y-2 text-[11px] font-mono text-cyber-muted">
            <LegendDot color={PALETTE.exposed}>Exposed</LegendDot>
            <LegendDot color={PALETTE.medium}>Medium Risk</LegendDot>
            <LegendDot color={PALETTE.forbidden}>Forbidden</LegendDot>
            <LegendDot color={PALETTE.unknown}>Not Found / Unknown</LegendDot>
            <LegendDot color={PALETTE.low}>Low Risk</LegendDot>
          </div>

          {empty && (
            <div className="mt-3 text-sm text-cyber-muted">
              No bucket findings yet — run a scan to populate the map.
            </div>
          )}
        </div>

        {/* Selected bucket / region details */}
        <SelectedPanel
          region={selectedRegion}
          regionBuckets={selectedRegionBuckets}
          selected={selectedBucket}
          onPick={setSelectedBucket}
          onClear={handleClearSelection}
        />
      </div>

      {/* Findings table */}
      {buckets.length > 0 && (
        <FindingsTable buckets={buckets} onSelect={handlePickFromTable} />
      )}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────
// Subcomponents
// ─────────────────────────────────────────────────────────────────────────

function KpiCard({
  label,
  value,
  accent,
}: {
  label: string;
  value: number;
  accent: string;
}) {
  return (
    <div className="rounded-lg border border-cyber-700/50 bg-cyber-900/40 px-3 py-2.5">
      <div className="text-[10px] uppercase tracking-widest text-cyber-muted">{label}</div>
      <div className={`mt-1 text-2xl font-bold font-mono ${accent}`}>{value}</div>
    </div>
  );
}

function LegendDot({ color, children }: { color: string; children: React.ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        className="inline-block w-2.5 h-2.5 rounded-full"
        style={{ backgroundColor: color, boxShadow: `0 0 6px ${color}` }}
        aria-hidden="true"
      />
      <span>{children}</span>
    </span>
  );
}

function FloatingTooltip({
  bucket,
  pos,
  regionCount,
}: {
  bucket: RegionBucket;
  pos: TooltipPos;
  regionCount: number;
}) {
  const provider = bucket.provider || "AWS S3";
  const region = bucket.aws_region || "—";
  const status = statusLabel(bucket.status);
  const severity = bucket.severity || "INFO";
  const evidence = evidenceText(bucket);
  const sampled = bucket.sampled_files_count ?? 0;
  const action = recommendedAction(bucket);

  return (
    <div
      className="absolute pointer-events-none rounded-lg border border-cyber-700 bg-cyber-900/95 backdrop-blur-sm px-3 py-2 text-xs shadow-xl shadow-black/50 z-30"
      style={{
        left: pos.x + TOOLTIP_OFFSET_X,
        top: pos.flipBelow ? pos.y + TOOLTIP_OFFSET_Y : pos.y - TOOLTIP_OFFSET_Y,
        transform: pos.flipBelow ? undefined : "translateY(-100%)",
        maxWidth: TOOLTIP_MAX_WIDTH,
        minWidth: 220,
      }}
    >
      <div className="text-cyber-text font-semibold truncate">{bucket.name}</div>
      {regionCount > 1 && (
        <div className="text-[10px] text-cyber-accent/80 mt-0.5">
          1 of {regionCount} buckets in this region — click for details
        </div>
      )}
      <div className="mt-1 grid grid-cols-[auto_1fr] gap-x-2 gap-y-0.5 text-cyber-muted">
        <span className="text-cyber-muted/70">Provider</span>
        <span className="text-cyber-text">{provider}</span>
        <span className="text-cyber-muted/70">Region</span>
        <span className="text-cyber-text">{region}</span>
        <span className="text-cyber-muted/70">Status</span>
        <span style={{ color: bucketColor(bucket) }}>{status}</span>
        <span className="text-cyber-muted/70">Severity</span>
        <span style={{ color: bucketColor(bucket) }}>{severity}</span>
        <span className="text-cyber-muted/70">Evidence</span>
        <span className="text-cyber-text break-words">{evidence}</span>
        <span className="text-cyber-muted/70">Sensitive files</span>
        <span className="text-cyber-text">{sampled}</span>
      </div>
      <div className="mt-2 pt-2 border-t border-cyber-700/60 text-cyber-muted/90 leading-snug">
        <span className="text-cyber-accent font-semibold">Action: </span>
        {action}
      </div>
    </div>
  );
}

function SelectedPanel({
  region,
  regionBuckets,
  selected,
  onPick,
  onClear,
}: {
  region: string | null;
  regionBuckets: RegionBucket[];
  selected: RegionBucket | null;
  onPick: (b: RegionBucket) => void;
  onClear: () => void;
}) {
  const showList = region && regionBuckets.length > 1 && !selected;

  return (
    <div className="rounded-lg border border-cyber-700/50 bg-cyber-900/40 p-4 min-h-[300px] flex flex-col">
      <div className="flex items-center justify-between mb-3">
        <h4 className="text-sm font-semibold text-cyber-text">Selected Bucket</h4>
        {(region || selected) && (
          <button
            onClick={onClear}
            className="text-[10px] font-mono text-cyber-muted hover:text-cyber-accent transition-colors"
          >
            Clear
          </button>
        )}
      </div>

      {!region && !selected && (
        <div className="flex-1 flex items-center justify-center text-center text-cyber-muted text-sm leading-relaxed px-2">
          Select a bucket marker to view exposure details.
        </div>
      )}

      {showList && (
        <>
          <div className="text-[11px] text-cyber-muted mb-2 font-mono">
            <span className="text-cyber-text">{region}</span> · {regionBuckets.length} buckets
          </div>
          {/* Show ~10 rows; remaining buckets reachable via internal scroll. */}
          <div className="space-y-1.5 overflow-y-auto pr-1 max-h-[480px]">
            {regionBuckets.map((b) => (
              <button
                key={b.name}
                onClick={() => onPick(b)}
                className="w-full text-left rounded-md border border-cyber-700/50 bg-cyber-900/40 hover:bg-cyber-800/40 px-3 py-2 transition-colors"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-mono text-cyber-text truncate">{b.name}</span>
                  <span
                    className="shrink-0 text-[10px] uppercase tracking-wider font-bold"
                    style={{ color: bucketColor(b) }}
                  >
                    {statusLabel(b.status)}
                  </span>
                </div>
                <div className="text-[10px] text-cyber-muted mt-0.5">
                  Severity {b.severity ?? "INFO"}
                </div>
              </button>
            ))}
          </div>
        </>
      )}

      {selected && <BucketDetail bucket={selected} />}
    </div>
  );
}

function BucketDetail({ bucket }: { bucket: RegionBucket }) {
  const provider = bucket.provider || "AWS S3";
  return (
    <div className="space-y-3 text-sm overflow-y-auto pr-1">
      <div>
        <div className="text-[10px] uppercase tracking-widest text-cyber-muted">Bucket</div>
        <div className="text-cyber-text font-mono break-all">{bucket.name}</div>
      </div>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Provider" value={provider} />
        <Field label="Region" value={bucket.aws_region || "—"} />
        <Field
          label="Status"
          value={statusLabel(bucket.status)}
          color={bucketColor(bucket)}
        />
        <Field
          label="Severity"
          value={bucket.severity || "INFO"}
          color={bucketColor(bucket)}
        />
      </div>
      <div>
        <div className="text-[10px] uppercase tracking-widest text-cyber-muted">Evidence</div>
        <div className="text-cyber-text text-xs leading-relaxed mt-1 break-words">
          {evidenceText(bucket)}
        </div>
      </div>
      {(bucket.sampled_files_count ?? 0) > 0 && (
        <div className="text-xs text-orange-300">
          {bucket.sampled_files_count} sampled file{bucket.sampled_files_count === 1 ? "" : "s"}
          {bucket.has_sensitive_data ? " · contains sensitive data" : ""}
        </div>
      )}
      <div className="rounded-md border border-cyber-accent/30 bg-cyber-accent/5 p-3 text-xs leading-relaxed text-cyber-text">
        <div className="text-[10px] uppercase tracking-widest text-cyber-accent mb-1">
          Recommended action
        </div>
        {recommendedAction(bucket)}
      </div>
    </div>
  );
}

function Field({
  label,
  value,
  color,
}: {
  label: string;
  value: string;
  color?: string;
}) {
  return (
    <div>
      <div className="text-[10px] uppercase tracking-widest text-cyber-muted">{label}</div>
      <div className="text-sm font-mono mt-0.5" style={color ? { color } : undefined}>
        {value}
      </div>
    </div>
  );
}

function FindingsTable({
  buckets,
  onSelect,
}: {
  buckets: RegionBucket[];
  onSelect: (b: RegionBucket) => void;
}) {
  return (
    <div className="rounded-lg border border-cyber-700/50 bg-cyber-900/40 p-3">
      <div className="flex items-center justify-between mb-2">
        <h4 className="text-sm font-semibold text-cyber-text">Findings</h4>
        <span className="text-[10px] text-cyber-muted font-mono">
          {buckets.length} {buckets.length === 1 ? "bucket" : "buckets"}
        </span>
      </div>
      {/* Fixed height + internal scroll; thead is sticky so it stays visible. */}
      <div className="overflow-x-auto overflow-y-auto max-h-[400px]">
        <table className="w-full text-xs font-mono text-cyber-muted">
          <thead className="text-[10px] uppercase tracking-wider border-b border-cyber-700/60 sticky top-0 bg-cyber-900/95 backdrop-blur-sm z-10">
            <tr>
              <th className="py-2 pr-3 text-left">Bucket</th>
              <th className="py-2 pr-3 text-left">Region</th>
              <th className="py-2 pr-3 text-left">Status</th>
              <th className="py-2 pr-3 text-left">Risk</th>
              <th className="py-2 pr-3 text-left">Evidence</th>
            </tr>
          </thead>
          <tbody>
            {buckets.map((b, idx) => (
              <tr
                key={`${b.name}-${idx}`}
                onClick={() => onSelect(b)}
                className="border-b border-cyber-700/30 hover:bg-cyber-800/30 cursor-pointer"
              >
                <td className="py-2 pr-3 text-cyber-text break-all">{b.name}</td>
                <td className="py-2 pr-3">{b.aws_region || "—"}</td>
                <td className="py-2 pr-3" style={{ color: bucketColor(b) }}>
                  {statusLabel(b.status)}
                </td>
                <td className="py-2 pr-3" style={{ color: bucketColor(b) }}>
                  {b.severity || "INFO"}
                </td>
                <td className="py-2 pr-3 max-w-[280px] truncate" title={evidenceText(b)}>
                  {evidenceText(b)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
