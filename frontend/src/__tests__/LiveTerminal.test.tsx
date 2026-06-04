import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import LiveTerminal from "../components/LiveTerminal";
import type { ScanProfileOption, WsScanHit } from "../types";

const OPTIONS: ScanProfileOption[] = [
  { value: "passive", label: "Passive", description: "p" },
  { value: "dryrun", label: "Dry Run", description: "d" },
  { value: "full", label: "Full Scan", description: "f" },
];

const renderTerminal = (overrides: Partial<React.ComponentProps<typeof LiveTerminal>> = {}) => {
  const onStopScan = vi.fn();
  const props = {
    scanProfile: "full" as const,
    scanProfileOptions: OPTIONS,
    progress: 50,
    liveLogs: [],
    liveHits: [] as WsScanHit[],
    modeDescription: "Streaming...",
    onStopScan,
    ...overrides,
  };
  return { ...render(<LiveTerminal {...props} />), onStopScan };
};

describe("LiveTerminal", () => {
  it("renders rounded progress %", () => {
    renderTerminal({ progress: 42.6 });
    expect(screen.getByText("43%")).toBeInTheDocument();
  });

  it("shows the active scan profile label", () => {
    renderTerminal({ scanProfile: "passive" });
    expect(screen.getByText(/\[Passive\]/)).toBeInTheDocument();
  });

  it("falls back to 'Full Scan' label when profile not in options", () => {
    renderTerminal({ scanProfile: "passive" as any, scanProfileOptions: [] });
    expect(screen.getByText(/\[Full Scan\]/)).toBeInTheDocument();
  });

  it("shows the empty-state for logs and hits", () => {
    renderTerminal();
    expect(screen.getByText(/Waiting for stage updates/)).toBeInTheDocument();
    expect(screen.getByText(/No actionable hits yet/)).toBeInTheDocument();
  });

  it("renders every live log line", () => {
    renderTerminal({ liveLogs: ["log one", "log two", "log three"] });
    expect(screen.getByText("log one")).toBeInTheDocument();
    expect(screen.getByText("log two")).toBeInTheDocument();
    expect(screen.getByText("log three")).toBeInTheDocument();
    expect(screen.queryByText(/Waiting for stage updates/)).not.toBeInTheDocument();
  });

  it("renders live hits with bucket name and HTTP info", () => {
    renderTerminal({
      liveHits: [
        { bucket: "leaky-bucket", status: 200, status_text: "EXPOSED", discoverySource: "CNAME" },
        { bucket: "denied-bucket", status: 403 },
      ],
    });
    expect(screen.getByText("leaky-bucket")).toBeInTheDocument();
    expect(screen.getByText("denied-bucket")).toBeInTheDocument();
    expect(screen.getByText(/HTTP 200/)).toBeInTheDocument();
    expect(screen.getByText(/HTTP 403/)).toBeInTheDocument();
    expect(screen.getByText(/EXPOSED/)).toBeInTheDocument();
    expect(screen.getByText(/CNAME/)).toBeInTheDocument();
    // Falls back to 'HIT' and 'Fuzzing' when fields missing
    expect(screen.getByText(/HIT/)).toBeInTheDocument();
    expect(screen.getByText(/Fuzzing/)).toBeInTheDocument();
  });

  it("invokes onStopScan when STOP SCAN is clicked", () => {
    const { onStopScan } = renderTerminal();
    fireEvent.click(screen.getByRole("button", { name: /STOP SCAN/i }));
    expect(onStopScan).toHaveBeenCalledTimes(1);
  });

  it("renders mode description text", () => {
    renderTerminal({ modeDescription: "Awesome mode running." });
    expect(screen.getByText("Awesome mode running.")).toBeInTheDocument();
  });
});
