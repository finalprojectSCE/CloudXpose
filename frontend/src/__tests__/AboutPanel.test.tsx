import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import AboutPanel from "../views/AboutPanel";

// jsdom doesn't ship IntersectionObserver — the panel uses it for reveal animations.
class MockIntersectionObserver {
  constructor(public _cb: any) {}
  observe() {}
  unobserve() {}
  disconnect() {}
  takeRecords() {
    return [];
  }
}

describe("AboutPanel", () => {
  beforeEach(() => {
    vi.stubGlobal("IntersectionObserver", MockIntersectionObserver as any);
  });

  it("renders the About heading", () => {
    render(<AboutPanel />);
    expect(screen.getByRole("heading", { name: /About/i })).toBeInTheDocument();
  });

  it("lists both co-founders", () => {
    render(<AboutPanel />);
    expect(screen.getByRole("heading", { name: /Matan Michaeli/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /Bar Alon/i })).toBeInTheDocument();
  });

  it("renders LinkedIn links to both founders' profiles", () => {
    render(<AboutPanel />);
    const links = screen.getAllByRole("link");
    const linkedinHrefs = links
      .map((a) => a.getAttribute("href"))
      .filter((h) => h && h.includes("linkedin.com"));
    expect(linkedinHrefs).toEqual(
      expect.arrayContaining([
        expect.stringContaining("matan-michaeli"),
        expect.stringContaining("bar-alon"),
      ])
    );
  });

  it("renders mailto links for each founder", () => {
    render(<AboutPanel />);
    const mailtos = screen
      .getAllByRole("link")
      .map((a) => a.getAttribute("href"))
      .filter((h) => h?.startsWith("mailto:"));
    expect(mailtos).toEqual(
      expect.arrayContaining([
        "mailto:matan2315@gmail.com",
        "mailto:barralonn@gmail.com",
      ])
    );
  });

  it("renders the supervisor acknowledgment", () => {
    render(<AboutPanel />);
    expect(screen.getByText(/Ms\. Alona Kutsyy/)).toBeInTheDocument();
  });

  it("renders all four milestones", () => {
    render(<AboutPanel />);
    expect(screen.getByText(/Concept & Research/)).toBeInTheDocument();
    // 'Recon Engine' is also referenced in a capability blurb; both should be present.
    expect(screen.getAllByText(/Recon Engine/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/Risk & Sensitivity Scoring/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Analytics & Evaluation/)).toBeInTheDocument();
  });

  it("renders all capability cards", () => {
    render(<AboutPanel />);
    expect(screen.getByText(/OSINT Recon Engine/)).toBeInTheDocument();
    // Two MITRE mentions exist; just confirm at least one.
    expect(screen.getAllByText(/MITRE ATT&CK/).length).toBeGreaterThan(0);
    expect(screen.getByText(/Interactive Analytics/)).toBeInTheDocument();
  });
});
