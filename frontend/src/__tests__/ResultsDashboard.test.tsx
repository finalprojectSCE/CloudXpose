import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";

// react-simple-maps is rendered inside BucketRegionMap. It pulls in a large
// SVG/world-atlas pipeline that isn't relevant to the dashboard logic under
// test, so we stub it with no-op components.
vi.mock("react-simple-maps", () => {
  const Pass = ({ children }: any) => children ?? null;
  const Empty = () => null;
  return {
    ComposableMap: Pass,
    Sphere: Empty,
    Graticule: Empty,
    Geographies: ({ children }: any) => (children ? children({ geographies: [] }) : null),
    Geography: Empty,
    Marker: Pass,
    Line: Empty,
  };
});

import ResultsDashboard from "../components/ResultsDashboard";
import type { ScanResult } from "../types";

const makeResult = (overrides: Partial<ScanResult> = {}): ScanResult => ({
  domain: "example.com",
  subdomainsFound: 5,
  riskScore: 50,
  aiAnalysis: "Stage 1 ran.\nStage 2 ran.",
  generatedBuckets: 4,
  generationSource: "deterministic",
  buckets: [],
  reconRecords: [],
  missesAndErrors: [],
  ...overrides,
});

describe("ResultsDashboard", () => {
  it("renders heading with the scanned domain", () => {
    render(<ResultsDashboard result={makeResult()} onStartNewScan={() => {}} />);
    expect(screen.getByText(/Scan Results/i)).toBeInTheDocument();
    expect(screen.getByText("example.com")).toBeInTheDocument();
  });

  it("calls onStartNewScan when the button is clicked", () => {
    const onStartNewScan = vi.fn();
    render(<ResultsDashboard result={makeResult()} onStartNewScan={onStartNewScan} />);
    fireEvent.click(screen.getByText(/Start New Scan/i));
    expect(onStartNewScan).toHaveBeenCalledTimes(1);
  });

  it("shows LOW RISK label for score < 30", () => {
    render(<ResultsDashboard result={makeResult({ riskScore: 10 })} onStartNewScan={() => {}} />);
    expect(screen.getByText(/LOW RISK/)).toBeInTheDocument();
    expect(screen.getByText("10/100")).toBeInTheDocument();
  });

  it("shows MEDIUM RISK label for score 30–69", () => {
    render(<ResultsDashboard result={makeResult({ riskScore: 50 })} onStartNewScan={() => {}} />);
    expect(screen.getByText(/MEDIUM RISK/)).toBeInTheDocument();
  });

  it("shows CRITICAL RISK label for score >= 70", () => {
    render(<ResultsDashboard result={makeResult({ riskScore: 85 })} onStartNewScan={() => {}} />);
    expect(screen.getByText(/CRITICAL RISK/)).toBeInTheDocument();
  });

  it("renders generation source label — DIC for deterministic", () => {
    render(
      <ResultsDashboard
        result={makeResult({ generationSource: "deterministic" })}
        onStartNewScan={() => {}}
      />
    );
    expect(screen.getByText("DIC")).toBeInTheDocument();
  });

  it("renders generation source label — AI for ai", () => {
    render(
      <ResultsDashboard
        result={makeResult({ generationSource: "ai" })}
        onStartNewScan={() => {}}
      />
    );
    expect(screen.getByText("AI")).toBeInTheDocument();
  });

  it("switches to Critical Findings tab and shows empty state when no findings", () => {
    render(<ResultsDashboard result={makeResult()} onStartNewScan={() => {}} />);
    fireEvent.click(screen.getByText(/Critical Findings/i));
    expect(screen.getByText(/No critical findings/i)).toBeInTheDocument();
  });

  it("lists HIGH-severity buckets in Critical Findings tab", () => {
    const result = makeResult({
      buckets: [
        {
          id: "1",
          name: "leaky-bucket",
          status: "EXPOSED",
          provider: "AWS S3",
          severity: "HIGH",
          discoveryMethod: "Deterministic-OSINT",
          httpStatus: 200,
          findings: "Bucket listable",
          timestamp: "",
        },
        {
          id: "2",
          name: "safe-bucket",
          status: "SECURE",
          provider: "AWS S3",
          severity: "LOW",
          discoveryMethod: "Deterministic-OSINT",
          httpStatus: 403,
          timestamp: "",
        },
      ],
    });
    render(<ResultsDashboard result={result} onStartNewScan={() => {}} />);
    fireEvent.click(screen.getByText(/Critical Findings/i));
    // Both the Critical Findings card and the full BucketsTable render the
    // bucket name — at least one must appear.
    expect(screen.getAllByText("leaky-bucket").length).toBeGreaterThanOrEqual(1);
    // The safe (LOW) bucket is in the BucketsTable below but NOT in the
    // critical findings card — verify the card section by checking the
    // surrounding red callout box only contains the leaky one.
    const findingCard = screen
      .getAllByText("leaky-bucket")[0]
      .closest("div.rounded-lg");
    expect(findingCard).not.toBeNull();
    expect(findingCard?.textContent).not.toContain("safe-bucket");
  });

  it("switches to Misses tab and shows empty state by default", () => {
    render(<ResultsDashboard result={makeResult()} onStartNewScan={() => {}} />);
    fireEvent.click(screen.getByText(/404 \/ Misses/i));
    expect(screen.getByText(/No misses captured/i)).toBeInTheDocument();
  });

  it("renders misses list when present", () => {
    const result = makeResult({
      missesAndErrors: [
        {
          bucket: "missing-bucket",
          status: "NOT_FOUND",
          http_status: 404,
          reason: "DNS NXDOMAIN",
          discoverySource: "Fuzzing",
        },
      ],
    });
    render(<ResultsDashboard result={result} onStartNewScan={() => {}} />);
    fireEvent.click(screen.getByText(/404 \/ Misses/i));
    expect(screen.getByText(/missing-bucket/)).toBeInTheDocument();
  });

  it("renders execution timeline section when metrics provided", () => {
    const result = makeResult({
      executionMetrics: { stage_1: 1.5, stage_2: 2.0, total_runtime: 5.0 },
    });
    render(<ResultsDashboard result={result} onStartNewScan={() => {}} />);
    expect(screen.getByText(/Execution Timeline/)).toBeInTheDocument();
    expect(screen.getByText(/Total: 5.00s/)).toBeInTheDocument();
    // Stages with no value show SKIPPED
    const skipped = screen.getAllByText(/SKIPPED/);
    expect(skipped.length).toBeGreaterThan(0);
  });

  it("hides execution timeline when no metrics provided", () => {
    render(
      <ResultsDashboard
        result={makeResult({ executionMetrics: undefined })}
        onStartNewScan={() => {}}
      />
    );
    expect(screen.queryByText(/Execution Timeline/)).not.toBeInTheDocument();
  });
});
