import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";

// Stub the SVG world map renderer so we can focus on data logic + interaction.
vi.mock("react-simple-maps", () => {
  const Pass = ({ children }: any) => <g>{children}</g>;
  const Empty = () => null;
  return {
    ComposableMap: ({ children }: any) => <svg>{children}</svg>,
    Sphere: Empty,
    Graticule: Empty,
    Geographies: ({ children }: any) => (children ? children({ geographies: [] }) : null),
    Geography: Empty,
    // Marker passes through children + click/mouse handlers so we can simulate clicks
    Marker: ({ children, onClick, onMouseEnter, onMouseMove, onMouseLeave }: any) => (
      <g
        data-testid="marker"
        onClick={onClick}
        onMouseEnter={onMouseEnter}
        onMouseMove={onMouseMove}
        onMouseLeave={onMouseLeave}
      >
        {children}
      </g>
    ),
    Line: Empty,
  };
});

import BucketRegionMap, { type RegionBucket } from "../components/BucketRegionMap";

describe("BucketRegionMap", () => {
  it("shows the empty-state message when no buckets are provided", () => {
    render(<BucketRegionMap buckets={[]} />);
    expect(screen.getByText(/No bucket findings yet/i)).toBeInTheDocument();
  });

  it("renders KPI cards with computed counts", () => {
    const buckets: RegionBucket[] = [
      { name: "a", aws_region: "us-east-1", status: "EXPOSED", severity: "HIGH" },
      { name: "b", aws_region: "us-east-1", status: "ACCESS_DENIED", severity: "LOW" },
      { name: "c", aws_region: "eu-west-1", status: "NOT_FOUND", severity: "INFO" },
      { name: "d", status: "EXPOSED", severity: "CRITICAL" }, // no region
    ];
    render(<BucketRegionMap buckets={buckets} />);
    // Total Buckets = 4
    const total = screen.getByText(/Total Buckets/i).parentElement;
    expect(total?.textContent).toContain("4");
    // Exposed Buckets = 2
    const exposed = screen.getByText(/Exposed Buckets/i).parentElement;
    expect(exposed?.textContent).toContain("2");
    // High Risk = HIGH + CRITICAL = 2
    const high = screen.getByText(/High Risk Findings/i).parentElement;
    expect(high?.textContent).toContain("2");
    // Regions Detected = us-east-1 + eu-west-1 = 2
    const regions = screen.getByText(/Regions Detected/i).parentElement;
    expect(regions?.textContent).toContain("2");
  });

  it("groups markers per region (one per region)", () => {
    const buckets: RegionBucket[] = [
      { name: "a", aws_region: "us-east-1", status: "EXPOSED" },
      { name: "b", aws_region: "us-east-1", status: "ACCESS_DENIED" },
      { name: "c", aws_region: "eu-west-1", status: "EXPOSED" },
    ];
    render(<BucketRegionMap buckets={buckets} />);
    // Two regions → two markers.
    expect(screen.getAllByTestId("marker")).toHaveLength(2);
  });

  it("ignores buckets in unknown regions for plotting but counts them in KPIs", () => {
    const buckets: RegionBucket[] = [
      { name: "real", aws_region: "us-east-1", status: "EXPOSED" },
      { name: "phantom", aws_region: "zz-fake-9", status: "EXPOSED" },
    ];
    render(<BucketRegionMap buckets={buckets} />);
    expect(screen.getAllByTestId("marker")).toHaveLength(1);
    // KPI for total buckets includes the phantom.
    const total = screen.getByText(/Total Buckets/i).parentElement;
    expect(total?.textContent).toContain("2");
  });

  it("populates findings table with one row per bucket", () => {
    const buckets: RegionBucket[] = [
      { name: "alpha", aws_region: "us-east-1", status: "EXPOSED", severity: "HIGH" },
      { name: "beta", aws_region: "eu-west-1", status: "NOT_FOUND", severity: "INFO" },
    ];
    render(<BucketRegionMap buckets={buckets} />);
    expect(screen.getByText("alpha")).toBeInTheDocument();
    expect(screen.getByText("beta")).toBeInTheDocument();
  });

  it("clicking a findings row selects the bucket in the details panel", () => {
    const buckets: RegionBucket[] = [
      {
        name: "leaky-bucket",
        aws_region: "us-east-1",
        status: "EXPOSED",
        severity: "HIGH",
        findings: "Bucket listable",
      },
    ];
    render(<BucketRegionMap buckets={buckets} />);
    // Default state has the empty hint.
    expect(screen.getByText(/Select a bucket marker/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("leaky-bucket"));
    // Bucket detail panel shows the bucket label/value pair.
    const labels = screen.getAllByText("Bucket");
    expect(labels.length).toBeGreaterThan(0);
    expect(screen.getByText(/Recommended action/i)).toBeInTheDocument();
    expect(screen.getAllByText(/leaky-bucket/).length).toBeGreaterThan(1);
  });

  it("clicking 'Clear' empties the selected detail panel", () => {
    const buckets: RegionBucket[] = [
      { name: "abc", aws_region: "us-east-1", status: "EXPOSED", severity: "HIGH" },
    ];
    render(<BucketRegionMap buckets={buckets} />);
    fireEvent.click(screen.getByText("abc"));
    expect(screen.queryByText(/Select a bucket marker/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByText(/Clear/i));
    expect(screen.getByText(/Select a bucket marker/)).toBeInTheDocument();
  });
});
