import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import SidebarItem from "../components/SidebarItem";

const DummyIcon = ({ className }: { className?: string }) => (
  <svg data-testid="icon" className={className} />
);

describe("SidebarItem", () => {
  it("renders label and icon", () => {
    render(<SidebarItem icon={DummyIcon} label="Dashboard" active={false} onClick={() => {}} />);
    expect(screen.getByText("Dashboard")).toBeInTheDocument();
    expect(screen.getByTestId("icon")).toBeInTheDocument();
  });

  it("calls onClick when clicked", () => {
    const onClick = vi.fn();
    render(<SidebarItem icon={DummyIcon} label="Recon" active={false} onClick={onClick} />);
    fireEvent.click(screen.getByRole("button"));
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it("applies active styles when active=true", () => {
    render(<SidebarItem icon={DummyIcon} label="Recon" active={true} onClick={() => {}} />);
    const btn = screen.getByRole("button");
    expect(btn.className).toMatch(/text-cyber-accent/);
    expect(btn.className).toMatch(/border-cyber-accent/);
    // The accent icon also gets a drop-shadow class.
    expect(screen.getByTestId("icon").getAttribute("class") || "").toMatch(/drop-shadow/);
  });

  it("applies inactive (muted) styles when active=false", () => {
    render(<SidebarItem icon={DummyIcon} label="Recon" active={false} onClick={() => {}} />);
    const btn = screen.getByRole("button");
    expect(btn.className).toMatch(/text-cyber-muted/);
    expect(btn.className).not.toMatch(/border-cyber-accent/);
    expect(screen.getByTestId("icon").getAttribute("class") || "").not.toMatch(/drop-shadow/);
  });
});
