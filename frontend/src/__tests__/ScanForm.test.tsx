import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import ScanForm from "../components/ScanForm";
import type { ScanProfileOption } from "../types";

const OPTIONS: ScanProfileOption[] = [
  { value: "passive", label: "Passive", description: "Read-only OSINT." },
  { value: "dryrun", label: "Dry Run", description: "Candidates only." },
  { value: "full", label: "Full", description: "Full pipeline." },
];

function renderForm(overrides: Partial<React.ComponentProps<typeof ScanForm>> = {}) {
  const setTargetInput = vi.fn();
  const setScanProfile = vi.fn();
  const onScan = vi.fn();
  const props = {
    targetInput: "",
    setTargetInput,
    scanProfile: "full" as const,
    setScanProfile,
    onScan,
    isScanning: false,
    options: OPTIONS,
    ...overrides,
  };
  const utils = render(<ScanForm {...props} />);
  return { ...utils, setTargetInput, setScanProfile, onScan };
}

describe("ScanForm", () => {
  it("renders heading and INITIATE SCAN button", () => {
    renderForm();
    expect(screen.getByText(/Acquisition/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /INITIATE SCAN/i })).toBeInTheDocument();
  });

  it("disables INITIATE SCAN when target is blank", () => {
    renderForm({ targetInput: "" });
    expect(screen.getByRole("button", { name: /INITIATE SCAN/i })).toBeDisabled();
  });

  it("disables INITIATE SCAN while scanning", () => {
    renderForm({ targetInput: "example.com", isScanning: true });
    expect(screen.getByRole("button", { name: /INITIATE SCAN/i })).toBeDisabled();
  });

  it("calls setTargetInput as user types", () => {
    const { setTargetInput } = renderForm();
    const input = screen.getByPlaceholderText(/company\.com/i);
    fireEvent.change(input, { target: { value: "example.com" } });
    expect(setTargetInput).toHaveBeenCalledWith("example.com");
  });

  it("invokes onScan with valid domain", () => {
    const { onScan } = renderForm({ targetInput: "example.com" });
    fireEvent.click(screen.getByRole("button", { name: /INITIATE SCAN/i }));
    expect(onScan).toHaveBeenCalledTimes(1);
  });

  it("blocks scan and shows error message for invalid target", () => {
    // "not_a_domain" — underscores are forbidden in both FQDN and bucket-name
    // regexes, so the input is rejected as a bucket name.
    const { onScan } = renderForm({ targetInput: "not_a_domain" });
    fireEvent.click(screen.getByRole("button", { name: /INITIATE SCAN/i }));
    expect(onScan).not.toHaveBeenCalled();
    const alert = screen.getByRole("alert");
    expect(alert).toBeInTheDocument();
    expect(alert).toHaveTextContent(/lowercase|forbidden|alphanumeric/i);
  });

  it("submits on Enter key when valid", () => {
    const { onScan } = renderForm({ targetInput: "example.com" });
    fireEvent.keyDown(screen.getByPlaceholderText(/company\.com/i), {
      key: "Enter",
    });
    expect(onScan).toHaveBeenCalledTimes(1);
  });

  it("renders profile buttons and switches profile on click", () => {
    const { setScanProfile } = renderForm({ scanProfile: "full" });
    const passiveBtn = screen.getByRole("button", { name: /Passive/i });
    fireEvent.click(passiveBtn);
    expect(setScanProfile).toHaveBeenCalledWith("passive");
  });

  it("reflects profile stage range — passive shows 1–3", () => {
    renderForm({ scanProfile: "passive" });
    expect(screen.getByText(/Running 1[–-]3 of 7/)).toBeInTheDocument();
  });

  it("reflects profile stage range — full shows 1–7", () => {
    renderForm({ scanProfile: "full" });
    expect(screen.getByText(/Running 1[–-]7 of 7/)).toBeInTheDocument();
  });

  it("clears error state when user resumes typing after a bad submit", () => {
    const { setTargetInput } = renderForm({ targetInput: "not_a_domain" });
    fireEvent.click(screen.getByRole("button", { name: /INITIATE SCAN/i }));
    expect(screen.queryByRole("alert")).toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText(/company\.com/i), {
      target: { value: "not_a_domain_" },
    });
    expect(setTargetInput).toHaveBeenCalledWith("not_a_domain_");
    // After the change handler clears submitAttempted, the alert should be gone.
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("sets aria-invalid=true on the input when error is visible", () => {
    renderForm({ targetInput: "not_a_domain" });
    fireEvent.click(screen.getByRole("button", { name: /INITIATE SCAN/i }));
    const input = screen.getByPlaceholderText(/company\.com/i);
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(input).toHaveAttribute("aria-describedby", "target-input-error");
  });

  it("does not mark aria-invalid before user attempts submit (even if invalid)", () => {
    renderForm({ targetInput: "not_a_domain" });
    const input = screen.getByPlaceholderText(/company\.com/i);
    // No submit yet → error is suppressed (no nagging while typing).
    expect(input).toHaveAttribute("aria-invalid", "false");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("disables button when targetInput is only whitespace", () => {
    renderForm({ targetInput: "   " });
    expect(screen.getByRole("button", { name: /INITIATE SCAN/i })).toBeDisabled();
  });

  it("does not call onScan when pressing Enter with an invalid target", () => {
    const { onScan } = renderForm({ targetInput: "not_a_domain" });
    fireEvent.keyDown(screen.getByPlaceholderText(/company\.com/i), { key: "Enter" });
    expect(onScan).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toBeInTheDocument();
  });

  it("does not submit on non-Enter key presses", () => {
    const { onScan } = renderForm({ targetInput: "example.com" });
    fireEvent.keyDown(screen.getByPlaceholderText(/company\.com/i), { key: "a" });
    fireEvent.keyDown(screen.getByPlaceholderText(/company\.com/i), { key: "Tab" });
    expect(onScan).not.toHaveBeenCalled();
  });

  it("reflects targetInput prop as the input's controlled value", () => {
    renderForm({ targetInput: "controlled.example.com" });
    const input = screen.getByPlaceholderText(/company\.com/i) as HTMLInputElement;
    expect(input.value).toBe("controlled.example.com");
  });

  it("renders all profile options with their descriptions", () => {
    renderForm();
    for (const opt of OPTIONS) {
      expect(screen.getByText(opt.label)).toBeInTheDocument();
      expect(screen.getByText(opt.description)).toBeInTheDocument();
    }
  });

  it("dryrun profile shows the 1–5 stage range and matching hint", () => {
    renderForm({ scanProfile: "dryrun" });
    expect(screen.getByText(/Running 1[–-]5 of 7/)).toBeInTheDocument();
    expect(screen.getByText(/Generate all bucket candidates/i)).toBeInTheDocument();
  });

  it("renders every pipeline-stage title in the brief", () => {
    renderForm({ scanProfile: "full" });
    expect(screen.getByText(/Active DNS \+ Chaos API/)).toBeInTheDocument();
    expect(screen.getByText(/Favicon Origin Hunt/)).toBeInTheDocument();
    expect(screen.getByText(/Passive DNS \+ Permutations/)).toBeInTheDocument();
    expect(screen.getByText(/Fuzzing \+ JS Scraping/)).toBeInTheDocument();
    expect(screen.getByText(/DNS \+ CNAME Hunting/)).toBeInTheDocument();
    expect(screen.getByText(/S3 Probing/)).toBeInTheDocument();
    expect(screen.getByText(/Hybrid Risk Analysis/)).toBeInTheDocument();
  });

  it("clicking the currently-selected profile still triggers setScanProfile (idempotent)", () => {
    const { setScanProfile } = renderForm({ scanProfile: "full" });
    const fullBtn = screen.getByRole("button", { name: /Full/i });
    fireEvent.click(fullBtn);
    expect(setScanProfile).toHaveBeenCalledWith("full");
  });

  it("switches between every profile when each button is clicked", () => {
    const { setScanProfile } = renderForm({ scanProfile: "full" });
    fireEvent.click(screen.getByRole("button", { name: /Passive/i }));
    fireEvent.click(screen.getByRole("button", { name: /Dry Run/i }));
    fireEvent.click(screen.getByRole("button", { name: /Full/i }));
    expect(setScanProfile).toHaveBeenNthCalledWith(1, "passive");
    expect(setScanProfile).toHaveBeenNthCalledWith(2, "dryrun");
    expect(setScanProfile).toHaveBeenNthCalledWith(3, "full");
  });

  it("renders the three status indicators (DNS, CNAME, Pattern Inference)", () => {
    renderForm();
    expect(screen.getByText(/DNS Resolution/i)).toBeInTheDocument();
    expect(screen.getByText(/CNAME Analysis/i)).toBeInTheDocument();
    expect(screen.getByText(/Pattern Inference/i)).toBeInTheDocument();
  });

  it("hover toggles the glow-opacity class on the input wrapper", () => {
    const { container } = renderForm();
    // The decorative blur div is the first element with -inset-1 + opacity class.
    const wrapper = container.querySelector(".group") as HTMLElement;
    const glow = wrapper.querySelector(".-inset-1") as HTMLElement;
    expect(glow.className).toMatch(/opacity-25/);
    fireEvent.mouseEnter(wrapper);
    expect(glow.className).toMatch(/opacity-60/);
    fireEvent.mouseLeave(wrapper);
    expect(glow.className).toMatch(/opacity-25/);
  });

  it("input wrapper gets red ring/border class only after a failed submit", () => {
    const { container } = renderForm({ targetInput: "not_a_domain" });
    const inputBox = container.querySelector(".relative.flex.bg-cyber-900") as HTMLElement;
    expect(inputBox.className).not.toMatch(/ring-red-500/);
    fireEvent.click(screen.getByRole("button", { name: /INITIATE SCAN/i }));
    expect(inputBox.className).toMatch(/ring-red-500/);
  });

  it("accepts bucket-style input (single hyphenated token) as valid", () => {
    const { onScan } = renderForm({ targetInput: "my-bucket-name" });
    fireEvent.click(screen.getByRole("button", { name: /INITIATE SCAN/i }));
    expect(onScan).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});
