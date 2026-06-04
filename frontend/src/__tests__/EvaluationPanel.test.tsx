import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

// Recharts hauls in d3 + ResizeObserver — stub to keep the test focused.
vi.mock("recharts", () => {
  const Pass = ({ children }: any) => <div>{children}</div>;
  const Empty = () => null;
  return {
    ResponsiveContainer: Pass,
    BarChart: Pass,
    LineChart: Pass,
    PieChart: Pass,
    Bar: Empty,
    Line: Empty,
    Pie: Empty,
    Cell: Empty,
    CartesianGrid: Empty,
    XAxis: Empty,
    YAxis: Empty,
    Tooltip: Empty,
    Legend: Empty,
  };
});

import EvaluationPanel from "../views/EvaluationPanel";

const SUMMARY_PAYLOAD = {
  ground_truth_size: 12,
  benchmark_runs: true,
  latest_benchmark_at: "2026-05-20",
  ai_audit_runs: false,
  reliability_runs: false,
  per_stage_samples: 5,
};

const BENCHMARK_PAYLOAD = {
  available: true,
  tools: [
    {
      tool_name: "ours",
      total_findings: 12,
      runtime_seconds: 5.6,
      precision: 0.9,
      recall: 0.8,
      f1: 0.85,
      has_ai_analysis: true,
      has_risk_score: true,
      has_executive_summary: true,
      has_cloudflare_bypass: true,
      has_js_scraping: true,
      binary_available: true,
      dangerous_files_found: 3,
    },
    {
      tool_name: "s3scanner",
      total_findings: 8,
      runtime_seconds: 4.0,
      precision: 0.7,
      recall: 0.6,
      f1: 0.65,
      has_ai_analysis: false,
      has_risk_score: false,
      has_executive_summary: false,
      has_cloudflare_bypass: false,
      has_js_scraping: false,
      binary_available: true,
      dangerous_files_found: 0,
    },
  ],
};

const METHODOLOGY_PAYLOAD = {
  tp_definition: "A finding is true-positive when ...",
  statistical_methods: [
    { name: "Wilson interval", alpha: 0.05, used_for: ["precision", "recall"] },
  ],
  baselines: [{ name: "s3scanner", mode: "binary" }],
  threats_to_validity: ["Ground truth coverage is limited."],
};

function mockFetchByPath(map: Record<string, any>) {
  return vi.fn().mockImplementation((url: string) => {
    const path = String(url).replace(/^https?:\/\/[^/]+/, "");
    const handler = map[path];
    if (!handler) {
      return Promise.resolve({
        ok: false,
        status: 404,
        text: async () => "not found",
      });
    }
    return Promise.resolve({
      ok: true,
      status: 200,
      json: async () => handler,
      text: async () => JSON.stringify(handler),
    });
  });
}

describe("EvaluationPanel", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      mockFetchByPath({
        "/api/v2/evaluation/summary": SUMMARY_PAYLOAD,
        "/api/v2/evaluation/benchmark": BENCHMARK_PAYLOAD,
        "/api/v2/evaluation/methodology": METHODOLOGY_PAYLOAD,
        "/analytics/metrics": {
          noise: {
            total_generated: 200,
            filtered_404: 150,
            actionable: 50,
            filter_pct: 75,
          },
          dataset: {
            total_scans: 4,
            pipeline_scans: 3,
            probe_scans: 1,
            latest_scanned_at: "2026-05-22",
          },
        },
      })
    );
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("renders the Evaluation heading and tabs", async () => {
    render(<EvaluationPanel />);
    expect(screen.getByText(/^Evaluation$/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Overview/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Tool Benchmark/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Per-Stage/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Methodology/i })).toBeInTheDocument();
  });

  it("loads + renders the summary tab stat cards", async () => {
    render(<EvaluationPanel />);
    await waitFor(() =>
      expect(screen.getByText("Ground Truth Size")).toBeInTheDocument()
    );
    expect(screen.getByText("12")).toBeInTheDocument(); // ground truth
    expect(screen.getByText("5")).toBeInTheDocument(); // per_stage_samples
    // benchmark_runs true → "Available"
    expect(screen.getAllByText(/Available/i).length).toBeGreaterThanOrEqual(1);
    // ai_audit_runs false → "No data"
    expect(screen.getAllByText(/No data/i).length).toBeGreaterThanOrEqual(1);
  });

  it("switches to Tool Benchmark and shows tool rows", async () => {
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Tool Benchmark/i }));
    // Tool names appear in two tables (capabilities + precision/recall).
    await waitFor(() =>
      expect(screen.getAllByText("ours").length).toBeGreaterThan(0)
    );
    expect(screen.getAllByText("s3scanner").length).toBeGreaterThan(0);
    // precision shown as percentage
    expect(screen.getByText("90.0%")).toBeInTheDocument();
    // dangerous-files badge for `ours`
    expect(screen.getByText("3")).toBeInTheDocument();
  });

  it("switches to Methodology and renders the TP definition", async () => {
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Methodology/i }));
    await waitFor(() =>
      expect(screen.getByText(/true-positive when/i)).toBeInTheDocument()
    );
    expect(screen.getByText(/Wilson interval/)).toBeInTheDocument();
    expect(screen.getByText("s3scanner")).toBeInTheDocument();
  });

  it("switches to Noise Reduction and shows filter %", async () => {
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Noise Reduction/i }));
    await waitFor(() => expect(screen.getByText("75.0%")).toBeInTheDocument());
    // Totals shown
    expect(screen.getByText("200")).toBeInTheDocument();
    expect(screen.getByText("150")).toBeInTheDocument();
    expect(screen.getByText("50")).toBeInTheDocument();
  });

  it("Noise Reduction shows error UI on fetch failure", async () => {
    vi.unstubAllGlobals();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 500,
        text: async () => "internal error",
      })
    );
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Noise Reduction/i }));
    await waitFor(() =>
      expect(screen.getByText(/internal error/)).toBeInTheDocument()
    );
  });

  it("Benchmark tab shows empty-state when not available", async () => {
    vi.unstubAllGlobals();
    vi.stubGlobal(
      "fetch",
      mockFetchByPath({
        "/api/v2/evaluation/summary": SUMMARY_PAYLOAD,
        "/api/v2/evaluation/benchmark": { available: false, tools: [] },
      })
    );
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Tool Benchmark/i }));
    await waitFor(() =>
      expect(
        screen.getByText(/Run the baseline benchmark/i)
      ).toBeInTheDocument()
    );
    expect(
      screen.getByText(/python -m evaluation\.run --mode benchmark/)
    ).toBeInTheDocument();
  });

  it("starts on the Overview tab and shows a loading state until summary resolves", async () => {
    vi.unstubAllGlobals();
    // Hold fetch open so we observe the loading UI.
    let resolveFn: any;
    vi.stubGlobal(
      "fetch",
      vi.fn().mockReturnValue(
        new Promise((resolve) => {
          resolveFn = resolve;
        })
      )
    );
    render(<EvaluationPanel />);
    expect(screen.getByText(/Loading evaluation metrics/i)).toBeInTheDocument();
    // Finish the request so the test cleanly tears down.
    resolveFn({ ok: true, status: 200, json: async () => SUMMARY_PAYLOAD, text: async () => "" });
    await waitFor(() =>
      expect(screen.queryByText(/Loading evaluation metrics/i)).not.toBeInTheDocument()
    );
  });

  it("Overview tab renders an error state when the summary fetch fails", async () => {
    vi.unstubAllGlobals();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 503,
        text: async () => "summary unavailable",
      })
    );
    render(<EvaluationPanel />);
    await waitFor(() =>
      expect(screen.getByText(/summary unavailable/)).toBeInTheDocument()
    );
  });

  it("Methodology tab renders threats-to-validity bullets and baselines", async () => {
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Methodology/i }));
    await waitFor(() =>
      expect(screen.getByText(/Ground truth coverage is limited/i)).toBeInTheDocument()
    );
    // Baseline row shows the baseline name + mode.
    expect(screen.getByText("s3scanner")).toBeInTheDocument();
    expect(screen.getByText("binary")).toBeInTheDocument();
  });

  it("Methodology tab renders statistical-method metadata (α + used_for)", async () => {
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Methodology/i }));
    await waitFor(() =>
      expect(screen.getByText(/Wilson interval/)).toBeInTheDocument()
    );
    // The used_for + alpha render in the same line.
    expect(screen.getByText(/Used for: precision, recall/)).toBeInTheDocument();
    expect(screen.getByText(/α=0\.05/)).toBeInTheDocument();
  });

  it("Per-Stage tab shows empty-state when no stage data is available", async () => {
    vi.unstubAllGlobals();
    vi.stubGlobal(
      "fetch",
      mockFetchByPath({
        "/api/v2/evaluation/summary": SUMMARY_PAYLOAD,
        "/api/v2/evaluation/per-stage": { available: false, stages: [], total_runs: 0 },
      })
    );
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Per-Stage/i }));
    await waitFor(() =>
      expect(
        screen.getByText(/Run the instrumented pipeline/i)
      ).toBeInTheDocument()
    );
    expect(
      screen.getByText(/python -m evaluation\.run --with-per-stage/)
    ).toBeInTheDocument();
  });

  it("Per-Stage tab renders overall classification stats when available", async () => {
    vi.unstubAllGlobals();
    vi.stubGlobal(
      "fetch",
      mockFetchByPath({
        "/api/v2/evaluation/summary": SUMMARY_PAYLOAD,
        "/api/v2/evaluation/per-stage": {
          available: true,
          total_runs: 3,
          overall: {
            available: true,
            precision: 0.9,
            recall: 0.85,
            f1: 0.875,
            specificity: 0.95,
            confusion: { tp: 9, fp: 1, tn: 19, fn: 1 },
          },
          stages: [
            {
              slug: "dns_brute",
              stage_id: 1,
              runs_observed: 3,
              avg_precision: 0.88,
              avg_recall: 0.8,
              avg_runtime_ms: 1200,
            },
          ],
        },
      })
    );
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Per-Stage/i }));
    await waitFor(() =>
      expect(screen.getByText(/Overall classification/i)).toBeInTheDocument()
    );
    // TP / FP / TN / FN composite cell
    expect(screen.getByText("9 / 1 / 19 / 1")).toBeInTheDocument();
    // Raw per-stage table renders the stage slug
    expect(screen.getByText("dns_brute")).toBeInTheDocument();
  });

  it("Per-Stage table flags 'not measured' rows with a badge + dash for P/R", async () => {
    vi.unstubAllGlobals();
    vi.stubGlobal(
      "fetch",
      mockFetchByPath({
        "/api/v2/evaluation/summary": SUMMARY_PAYLOAD,
        "/api/v2/evaluation/per-stage": {
          available: true,
          total_runs: 2,
          stages: [
            {
              slug: "ai_triage",
              stage_id: 7,
              runs_observed: 2,
              avg_precision: 0,
              avg_recall: 0,
              avg_runtime_ms: 300,
              tokens_saved_ratio: 0.4,
              missed_recall_estimate: 0.02,
            },
            {
              slug: "favicon",
              stage_id: 2,
              runs_observed: 0,
              avg_precision: 0,
              avg_recall: 0,
              avg_runtime_ms: 0,
              not_measured: true,
              reason: "no favicon hashes in fixtures",
            },
          ],
        },
      })
    );
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Per-Stage/i }));
    await waitFor(() =>
      expect(screen.getByText("ai_triage")).toBeInTheDocument()
    );
    // not-measured badge for favicon stage
    expect(screen.getByText(/not measured/i)).toBeInTheDocument();
    // tokens-saved cell for ai_triage rendered as "40.0%"
    expect(screen.getByText("40.0%")).toBeInTheDocument();
    // ai_triage row should display "metric: tokens saved" descriptor.
    expect(screen.getByText(/metric: tokens saved/i)).toBeInTheDocument();
  });

  it("Benchmark tab renders Jaccard matrix when payload includes it", async () => {
    vi.unstubAllGlobals();
    vi.stubGlobal(
      "fetch",
      mockFetchByPath({
        "/api/v2/evaluation/summary": SUMMARY_PAYLOAD,
        "/api/v2/evaluation/benchmark": {
          ...BENCHMARK_PAYLOAD,
          jaccard_matrix: {
            ours: { ours: 1.0, s3scanner: 0.42 },
            s3scanner: { ours: 0.42, s3scanner: 1.0 },
          },
        },
      })
    );
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Tool Benchmark/i }));
    await waitFor(() =>
      expect(screen.getByText(/Finding overlap \(Jaccard\)/)).toBeInTheDocument()
    );
    // Off-diagonal value rendered with two decimal places.
    expect(screen.getAllByText("0.42").length).toBeGreaterThanOrEqual(1);
    // Diagonal 1.00 also appears.
    expect(screen.getAllByText("1.00").length).toBeGreaterThanOrEqual(2);
  });

  it("Noise Reduction tab shows the no-data hint when dataset is empty", async () => {
    vi.unstubAllGlobals();
    vi.stubGlobal(
      "fetch",
      mockFetchByPath({
        "/api/v2/evaluation/summary": SUMMARY_PAYLOAD,
        "/analytics/metrics": {
          noise: { total_generated: 0, filtered_404: 0, actionable: 0, filter_pct: 0 },
          dataset: { total_scans: 0, pipeline_scans: 0, probe_scans: 0, latest_scanned_at: null },
        },
      })
    );
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Noise Reduction/i }));
    // "No candidates generated yet" appears in BOTH the yellow banner AND
    // the pie-chart fallback — that's the empty-state fingerprint we want.
    await waitFor(() =>
      expect(
        screen.getAllByText(/No candidates generated yet/i).length
      ).toBeGreaterThanOrEqual(2)
    );
  });

  it("Noise Reduction Refresh button re-issues the analytics fetch", async () => {
    render(<EvaluationPanel />);
    fireEvent.click(screen.getByRole("button", { name: /Noise Reduction/i }));
    await waitFor(() => expect(screen.getByText("75.0%")).toBeInTheDocument());
    const before = (globalThis.fetch as any).mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: /Refresh/i }));
    await waitFor(() =>
      expect((globalThis.fetch as any).mock.calls.length).toBeGreaterThan(before)
    );
  });

  it("Switching tabs back to Overview re-renders the stat cards (tab refetches)", async () => {
    render(<EvaluationPanel />);
    await waitFor(() =>
      expect(screen.getByText("Ground Truth Size")).toBeInTheDocument()
    );
    fireEvent.click(screen.getByRole("button", { name: /Methodology/i }));
    await waitFor(() =>
      expect(screen.getByText(/true-positive when/i)).toBeInTheDocument()
    );
    // Switching back unmounts/remounts SummaryTab — it re-fetches and the
    // stat cards re-appear once the promise resolves.
    fireEvent.click(screen.getByRole("button", { name: /Overview/i }));
    await waitFor(() =>
      expect(screen.getByText("Ground Truth Size")).toBeInTheDocument()
    );
  });
});
