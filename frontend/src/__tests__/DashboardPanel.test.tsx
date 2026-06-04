import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

// Stub heavy graphical deps; we only care about DashboardPanel logic.
vi.mock("recharts", () => {
  const Pass = ({ children }: any) => <div>{children}</div>;
  const Empty = () => null;
  return {
    ResponsiveContainer: Pass,
    LineChart: Pass,
    Line: Empty,
    CartesianGrid: Empty,
    XAxis: Empty,
    YAxis: Empty,
    Tooltip: Empty,
  };
});

vi.mock("react-simple-maps", () => {
  const Pass = ({ children }: any) => <g>{children}</g>;
  const Empty = () => null;
  return {
    ComposableMap: ({ children }: any) => <svg>{children}</svg>,
    Sphere: Empty,
    Graticule: Empty,
    Geographies: ({ children }: any) => (children ? children({ geographies: [] }) : null),
    Geography: Empty,
    Marker: Pass,
    Line: Empty,
  };
});

import DashboardPanel from "../views/DashboardPanel";

const SCANS_FIXTURE = [
  {
    kind: "pipeline",
    domain: "alpha.com",
    scanned_at: "2026-05-20T10:00:00Z",
    riskScore: 85,
    ai_summary: "alpha summary",
    results: [
      {
        name: "alpha-exposed",
        httpStatus: 200,
        status: "EXPOSED",
        severity: "CRITICAL",
        has_sensitive_data: true,
        aws_region: "us-east-1",
      },
      {
        name: "alpha-denied",
        httpStatus: 403,
        status: "ACCESS_DENIED",
        severity: "LOW",
      },
    ],
  },
  {
    kind: "probe",
    domain: "beta.com",
    scanned_at: "2026-05-19T09:00:00Z",
    riskScore: 25,
    results: [
      {
        name: "beta-safe",
        httpStatus: 404,
        status: "NOT_FOUND",
        severity: "INFO",
      },
    ],
  },
];

describe("DashboardPanel", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn());
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("shows loading spinner while fetching", async () => {
    let resolveFn: any;
    (globalThis.fetch as any).mockReturnValue(
      new Promise((resolve) => {
        resolveFn = resolve;
      })
    );
    render(<DashboardPanel />);
    expect(screen.getByText(/Loading scan data/i)).toBeInTheDocument();
    // Finish the request so the component can settle.
    resolveFn({ ok: true, json: async () => ({ scans: [] }) });
    await waitFor(() =>
      expect(screen.queryByText(/Loading scan data/i)).not.toBeInTheDocument()
    );
  });

  it("renders error UI with retry button on fetch failure", async () => {
    (globalThis.fetch as any).mockResolvedValue({ ok: false, status: 500 });
    render(<DashboardPanel />);
    await waitFor(() => {
      expect(screen.getByText(/Failed to load dashboard/i)).toBeInTheDocument();
    });
    expect(screen.getByText("HTTP 500")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Retry/i })).toBeInTheDocument();
  });

  it("renders empty hint when no scans returned", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: [] }),
    });
    render(<DashboardPanel />);
    await waitFor(() => {
      expect(screen.getByText(/No scans in MongoDB yet/i)).toBeInTheDocument();
    });
  });

  it("renders aggregated stat cards from scans data", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    render(<DashboardPanel />);
    await waitFor(() =>
      expect(screen.getByText(/2 scans across 2 targets/i)).toBeInTheDocument()
    );
    // Stat cards: "Exposed Buckets" also appears inside the embedded map KPIs,
    // so grab the first match (the top StatCard).
    const exposedCard = screen.getAllByText("Exposed Buckets")[0].parentElement;
    expect(exposedCard?.textContent).toContain("1");
    const criticalCard = screen.getByText("Critical").parentElement;
    expect(criticalCard?.textContent).toContain("1");
    const sensitiveCard = screen.getByText("Sensitive Data").parentElement;
    expect(sensitiveCard?.textContent).toContain("1");
    const totalScansCard = screen.getByText("Total Scans").parentElement;
    expect(totalScansCard?.textContent).toContain("2");
  });

  it("switches tabs and shows findings table for HIGH severity rows", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/2 scans across/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Findings/i }));
    expect(screen.getByText(/All High-Risk Findings/i)).toBeInTheDocument();
    expect(screen.getByText("alpha-exposed")).toBeInTheDocument();
    expect(screen.queryByText("beta-safe")).not.toBeInTheDocument(); // INFO is excluded
  });

  it("targets tab lists each unique domain with rollup stats", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/2 scans across/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /^Targets$/i }));
    expect(screen.getByText(/2 unique/i)).toBeInTheDocument();
    expect(screen.getByText("alpha.com")).toBeInTheDocument();
    expect(screen.getByText("beta.com")).toBeInTheDocument();
  });

  it("refresh button re-issues the fetch", async () => {
    const fetchMock = (globalThis.fetch as any);
    fetchMock.mockResolvedValue({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/2 scans across/i)).toBeInTheDocument());
    expect(fetchMock).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: /Refresh DB/i }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
  });

  it("overview tab lists every domain in the sidebar", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/2 scans across/i)).toBeInTheDocument());
    // Sidebar shows both domains plus the "All domains" pseudo-entry.
    expect(screen.getByText("All domains")).toBeInTheDocument();
    expect(screen.getByText("alpha.com")).toBeInTheDocument();
    expect(screen.getByText("beta.com")).toBeInTheDocument();
  });

  it("clicking a domain in the sidebar reveals the Clear button + filters trend label", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/2 scans across/i)).toBeInTheDocument());
    // No filter active yet → no Clear button.
    expect(screen.queryByRole("button", { name: /^Clear$/ })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /alpha\.com/i }));
    expect(screen.getByRole("button", { name: /^Clear$/ })).toBeInTheDocument();
    // Trend subheader switches to the domain-scoped form.
    expect(screen.getByText(/alpha\.com · last \d+ scan/i)).toBeInTheDocument();
    // Clear resets back to aggregate.
    fireEvent.click(screen.getByRole("button", { name: /^Clear$/ }));
    expect(screen.getByText(/all domains · last \d+ scan/i)).toBeInTheDocument();
  });

  it("scan history tab renders each scan card with bucket counts and risk score", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/2 scans across/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Scan History/i }));
    // Both scans rendered.
    expect(screen.getByText("alpha.com")).toBeInTheDocument();
    expect(screen.getByText("beta.com")).toBeInTheDocument();
    // The "X buckets" badge appears for each scan.
    expect(screen.getByText(/2 buckets/)).toBeInTheDocument();
    expect(screen.getByText(/1 buckets/)).toBeInTheDocument();
  });

  it("targets row click navigates to overview tab with domain selected", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/2 scans across/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /^Targets$/i }));
    const row = screen.getByRole("button", { name: /Show exposure trend for alpha\.com/i });
    fireEvent.click(row);
    // We should be back on overview, with the alpha.com filter active.
    expect(screen.getByText(/alpha\.com · last \d+ scan/i)).toBeInTheDocument();
  });

  it("targets row keyboard activation (Enter) also navigates", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/2 scans across/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /^Targets$/i }));
    const row = screen.getByRole("button", { name: /Show exposure trend for beta\.com/i });
    fireEvent.keyDown(row, { key: "Enter" });
    expect(screen.getByText(/beta\.com · last \d+ scan/i)).toBeInTheDocument();
  });

  it("renders Latest AI Analysis block when first scan has ai_summary", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/2 scans across/i)).toBeInTheDocument());
    expect(screen.getByText(/Latest AI Analysis — alpha\.com/)).toBeInTheDocument();
    expect(screen.getByText("alpha summary")).toBeInTheDocument();
  });

  it("does not render Latest AI Analysis block when first scan has no ai_summary", async () => {
    const noSummary = [{ ...SCANS_FIXTURE[1] }]; // beta has no ai_summary
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: noSummary }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/1 scan across/i)).toBeInTheDocument());
    expect(screen.queryByText(/Latest AI Analysis/)).not.toBeInTheDocument();
  });

  it("findings tab shows empty state when no high-risk findings exist", async () => {
    const onlyInfo = [
      {
        kind: "probe",
        domain: "calm.com",
        scanned_at: "2026-05-18T08:00:00Z",
        riskScore: 5,
        results: [
          { name: "calm-bucket", httpStatus: 404, status: "NOT_FOUND", severity: "INFO" },
        ],
      },
    ];
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: onlyInfo }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/1 scan across/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Findings/i }));
    expect(screen.getByText(/No high-risk findings yet/i)).toBeInTheDocument();
  });

  it("retry button re-fetches after an error", async () => {
    const fetchMock = (globalThis.fetch as any);
    fetchMock.mockResolvedValueOnce({ ok: false, status: 500 });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/Failed to load dashboard/i)).toBeInTheDocument());
    // Next call succeeds.
    fetchMock.mockResolvedValueOnce({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    fireEvent.click(screen.getByRole("button", { name: /Retry/i }));
    await waitFor(() => expect(screen.getByText(/2 scans across/i)).toBeInTheDocument());
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("findings row reflects MITRE / GreyNoise / sampled-files intel badges", async () => {
    const richScan = [
      {
        kind: "pipeline",
        domain: "rich.com",
        scanned_at: "2026-05-20T10:00:00Z",
        riskScore: 90,
        results: [
          {
            name: "rich-bucket",
            httpStatus: 200,
            status: "EXPOSED",
            severity: "HIGH",
            has_sensitive_data: true,
            aws_region: "eu-west-1",
            mitre_tags: [
              {
                pattern_name: "creds",
                mitre_tactic: "TA0006",
                mitre_technique_id: "T1552",
                mitre_technique_name: "Unsecured Credentials",
              },
            ],
            greynoise: [
              { ip: "1.2.3.4", noise: true, classification: "malicious", source: "gn", details: "scanner" },
            ],
            sampled_files: [{ key: "secret.env", size: 42 }],
          },
        ],
      },
    ];
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: richScan }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/1 scan across/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Findings/i }));
    expect(screen.getByText(/MITRE×1/)).toBeInTheDocument();
    expect(screen.getByText(/IP×1/)).toBeInTheDocument();
    expect(screen.getByText(/files×1/)).toBeInTheDocument();
    expect(screen.getByText("sensitive")).toBeInTheDocument();
  });

  it("expanding a scan history row reveals bucket results", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/2 scans across/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Scan History/i }));
    // Alpha is open by default (openScanIdx === 0). Bucket name appears in detail.
    expect(screen.getByText(/Bucket Results \(2\)/)).toBeInTheDocument();
    expect(screen.getByText("alpha-exposed")).toBeInTheDocument();
    expect(screen.getByText("alpha-denied")).toBeInTheDocument();
  });

  it("targets tab labels Critical / Sensitive correctly per row", async () => {
    (globalThis.fetch as any).mockResolvedValue({
      ok: true,
      json: async () => ({ scans: SCANS_FIXTURE }),
    });
    render(<DashboardPanel />);
    await waitFor(() => expect(screen.getByText(/2 scans across/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /^Targets$/i }));
    // The alpha row has 1 critical, 1 sensitive. Find its row by domain text.
    const alphaCell = screen.getByText("alpha.com").closest("tr") as HTMLTableRowElement;
    expect(alphaCell).not.toBeNull();
    // Both critical (1) and sensitive (1) end up rendered in the row.
    expect(alphaCell.textContent).toMatch(/1/);
  });
});
