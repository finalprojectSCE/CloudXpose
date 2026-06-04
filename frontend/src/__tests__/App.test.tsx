import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

// Heavy chart and map libs stubbed out.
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

// IntersectionObserver is needed by AboutPanel.
class MockIO {
  constructor(public _cb: any) {}
  observe() {}
  unobserve() {}
  disconnect() {}
  takeRecords() {
    return [];
  }
}

import App from "../App";

const renderApp = (initialEntries: string[] = ["/"]) =>
  render(
    <MemoryRouter initialEntries={initialEntries}>
      <App />
    </MemoryRouter>
  );

describe("App", () => {
  beforeEach(() => {
    vi.stubGlobal("IntersectionObserver", MockIO as any);
    // Default: fetch returns empty scans so DashboardPanel can settle quickly.
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({ scans: [] }),
        text: async () => "",
      })
    );
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("renders sidebar with the four navigation entries", () => {
    renderApp();
    expect(screen.getByText("Dashboard")).toBeInTheDocument();
    expect(screen.getByText("Intelligent Recon")).toBeInTheDocument();
    expect(screen.getByText("Evaluation")).toBeInTheDocument();
    expect(screen.getByText("About Us")).toBeInTheDocument();
  });

  it("renders the ReconPanel by default at /", () => {
    renderApp(["/"]);
    expect(screen.getByRole("button", { name: /INITIATE SCAN/i })).toBeInTheDocument();
  });

  it("renders the System Console only on the recon route", () => {
    renderApp(["/"]);
    expect(screen.getByText(/System Console/i)).toBeInTheDocument();
  });

  it("hides the System Console on non-recon routes", async () => {
    renderApp(["/about"]);
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: /About/i })).toBeInTheDocument()
    );
    expect(screen.queryByText(/System Console/i)).not.toBeInTheDocument();
  });

  it("renders DashboardPanel when navigated to /dashboard", async () => {
    renderApp(["/dashboard"]);
    await waitFor(() =>
      expect(screen.getByText(/Security Operations Dashboard/i)).toBeInTheDocument()
    );
  });

  it("renders EvaluationPanel at /evaluation", async () => {
    renderApp(["/evaluation"]);
    // "Evaluation" appears both in the sidebar and as the panel heading.
    const matches = screen.getAllByText(/^Evaluation$/);
    expect(matches.length).toBeGreaterThanOrEqual(1);
    // Confirm the panel-specific subtitle is present.
    expect(screen.getByText(/Rigorous, ground-truth-backed/i)).toBeInTheDocument();
  });

  it("navigates to /dashboard when sidebar entry clicked", async () => {
    renderApp(["/"]);
    fireEvent.click(screen.getByText("Dashboard"));
    await waitFor(() =>
      expect(screen.getByText(/Security Operations Dashboard/i)).toBeInTheDocument()
    );
  });

  it("renders the initial 'System initialized.' log line", () => {
    renderApp(["/"]);
    expect(screen.getByText(/System initialized\./)).toBeInTheDocument();
  });

  it("renders footer credit", () => {
    renderApp(["/"]);
    expect(screen.getByText(/Created By Bar Alon/i)).toBeInTheDocument();
  });
});
