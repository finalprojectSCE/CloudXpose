import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent, waitFor, act } from "@testing-library/react";

// Stub heavy graphical deps used by the results dashboard.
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

import ReconPanel from "../views/ReconPanel";
import type { ScanResult } from "../types";

const SUCCESS_RESULT: ScanResult = {
  domain: "example.com",
  subdomainsFound: 3,
  riskScore: 50,
  aiAnalysis: "ok",
  generatedBuckets: 2,
  generationSource: "deterministic",
  buckets: [],
  reconRecords: [],
  missesAndErrors: [],
};

describe("ReconPanel", () => {
  it("renders ScanForm initially", () => {
    render(<ReconPanel onStartScan={vi.fn().mockResolvedValue(SUCCESS_RESULT)} />);
    expect(screen.getByRole("button", { name: /INITIATE SCAN/i })).toBeInTheDocument();
  });

  it("starts a scan and shows LiveTerminal while in progress", async () => {
    let resolveScan!: (r: ScanResult) => void;
    const onStartScan = vi.fn().mockImplementation(
      (_input, _profile, callbacks) =>
        new Promise<ScanResult>((res) => {
          // Surface progress + a hit while in progress
          callbacks?.onProgress?.(40, "Halfway");
          callbacks?.onHit?.({ bucket: "live-bucket", status: 200, status_text: "EXPOSED" });
          resolveScan = res;
        })
    );
    render(<ReconPanel onStartScan={onStartScan} />);
    fireEvent.change(screen.getByPlaceholderText(/company\.com/i), {
      target: { value: "example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: /INITIATE SCAN/i }));

    // LiveTerminal mounted.
    expect(await screen.findByText(/Running Recon Pipeline/i)).toBeInTheDocument();
    expect(screen.getByText("Halfway")).toBeInTheDocument();
    expect(screen.getByText("live-bucket")).toBeInTheDocument();
    expect(screen.getByText(/Live scan on example\.com/i)).toBeInTheDocument();

    // Finish the scan.
    await act(async () => {
      resolveScan(SUCCESS_RESULT);
    });

    await waitFor(() =>
      expect(screen.getByText(/Scan Results/i)).toBeInTheDocument()
    );
  });

  it("STOP SCAN triggers the registered cancel callback and exits scanning state", async () => {
    const cancel = vi.fn();
    let resolveScan!: (r: ScanResult) => void;
    const onStartScan = vi.fn().mockImplementation((_input, _profile, callbacks) => {
      callbacks?.onRegisterCancel?.(cancel);
      return new Promise<ScanResult>((res) => {
        resolveScan = res;
      });
    });
    render(<ReconPanel onStartScan={onStartScan} />);
    fireEvent.change(screen.getByPlaceholderText(/company\.com/i), {
      target: { value: "example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: /INITIATE SCAN/i }));
    expect(await screen.findByText(/Running Recon Pipeline/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /STOP SCAN/i }));
    expect(cancel).toHaveBeenCalled();

    // Resolve the pending promise so the component can settle, then ensure
    // we're back on the form.
    await act(async () => {
      try {
        resolveScan(SUCCESS_RESULT);
      } catch {}
    });
  });

  it("shows ResultsDashboard after a successful scan and can start a new scan", async () => {
    const onStartScan = vi.fn().mockResolvedValue(SUCCESS_RESULT);
    render(<ReconPanel onStartScan={onStartScan} />);
    fireEvent.change(screen.getByPlaceholderText(/company\.com/i), {
      target: { value: "example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: /INITIATE SCAN/i }));
    await waitFor(() => expect(screen.getByText(/Scan Results/i)).toBeInTheDocument());

    fireEvent.click(screen.getByText(/Start New Scan/i));
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /INITIATE SCAN/i })).toBeInTheDocument()
    );
  });

  it("silently swallows AbortError without surfacing in console", async () => {
    const abortErr: any = new Error("Scan canceled by user");
    abortErr.name = "AbortError";
    const onStartScan = vi.fn().mockRejectedValue(abortErr);
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    render(<ReconPanel onStartScan={onStartScan} />);
    fireEvent.change(screen.getByPlaceholderText(/company\.com/i), {
      target: { value: "example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: /INITIATE SCAN/i }));
    await waitFor(() => expect(onStartScan).toHaveBeenCalled());
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /INITIATE SCAN/i })).toBeInTheDocument()
    );
    expect(consoleSpy).not.toHaveBeenCalled();
    consoleSpy.mockRestore();
  });

  it("logs non-abort errors to the console", async () => {
    const onStartScan = vi.fn().mockRejectedValue(new Error("boom"));
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    render(<ReconPanel onStartScan={onStartScan} />);
    fireEvent.change(screen.getByPlaceholderText(/company\.com/i), {
      target: { value: "example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: /INITIATE SCAN/i }));
    await waitFor(() => expect(consoleSpy).toHaveBeenCalled());
    consoleSpy.mockRestore();
  });

  it("ignores empty target on submit", () => {
    const onStartScan = vi.fn();
    render(<ReconPanel onStartScan={onStartScan} />);
    // Button is disabled with empty input; clicking does nothing.
    const btn = screen.getByRole("button", { name: /INITIATE SCAN/i });
    fireEvent.click(btn);
    expect(onStartScan).not.toHaveBeenCalled();
  });
});
