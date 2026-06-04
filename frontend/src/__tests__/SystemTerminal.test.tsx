import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import SystemTerminal from "../components/SystemTerminal";
import type { LogEntry } from "../types";

const log = (level: LogEntry["level"], message: string, timestamp = "12:00:00"): LogEntry => ({
  level,
  message,
  timestamp,
});

describe("SystemTerminal", () => {
  it("renders empty-state placeholder when no logs", () => {
    render(<SystemTerminal logs={[]} />);
    expect(screen.getByText(/No system activity/i)).toBeInTheDocument();
    expect(screen.getByText(/System Console/i)).toBeInTheDocument();
  });

  it("renders each log row with timestamp + level + message", () => {
    const logs: LogEntry[] = [
      log("INFO", "starting", "10:00:01"),
      log("WARN", "be careful", "10:00:02"),
      log("ERROR", "boom", "10:00:03"),
      log("SUCCESS", "done", "10:00:04"),
    ];
    render(<SystemTerminal logs={logs} />);
    expect(screen.getByText("starting")).toBeInTheDocument();
    expect(screen.getByText("be careful")).toBeInTheDocument();
    expect(screen.getByText("boom")).toBeInTheDocument();
    expect(screen.getByText("done")).toBeInTheDocument();
    expect(screen.getByText("[10:00:01]")).toBeInTheDocument();
    expect(screen.getByText("INFO")).toBeInTheDocument();
    expect(screen.getByText("WARN")).toBeInTheDocument();
    expect(screen.getByText("ERROR")).toBeInTheDocument();
    expect(screen.getByText("SUCCESS")).toBeInTheDocument();
  });

  it("applies blue color class to INFO and yellow to WARN", () => {
    render(<SystemTerminal logs={[log("INFO", "i"), log("WARN", "w")]} />);
    expect(screen.getByText("INFO").className).toMatch(/text-blue-400/);
    expect(screen.getByText("WARN").className).toMatch(/text-yellow-400/);
  });

  it("applies red color class to ERROR and accent to SUCCESS", () => {
    render(<SystemTerminal logs={[log("ERROR", "e"), log("SUCCESS", "s")]} />);
    expect(screen.getByText("ERROR").className).toMatch(/text-red-400/);
    expect(screen.getByText("SUCCESS").className).toMatch(/text-cyber-accent/);
  });

  it("hides the empty placeholder when logs are present", () => {
    render(<SystemTerminal logs={[log("INFO", "anything")]} />);
    expect(screen.queryByText(/No system activity/i)).not.toBeInTheDocument();
  });
});
