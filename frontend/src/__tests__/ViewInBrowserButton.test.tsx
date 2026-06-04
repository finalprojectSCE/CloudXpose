import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import ViewInBrowserButton, {
  isBucketViewable,
  isValidBucketName,
  s3PublicUrl,
} from "../components/ViewInBrowserButton";

describe("isValidBucketName", () => {
  it.each([
    "my-bucket",
    "a1b2",
    "abc",
    "site.assets.prod",
    "level1-bucket",
  ])("accepts %s", (name) => {
    expect(isValidBucketName(name)).toBe(true);
  });

  it.each([
    null,
    undefined,
    "",
    "ab", // too short
    "a".repeat(64), // too long
    "Bucket", // uppercase
    "my_bucket", // underscore
    "my bucket", // space
    "-leading",
    "trailing-",
    "double..dot",
    "../etc/passwd",
  ])("rejects %s", (name) => {
    expect(isValidBucketName(name as any)).toBe(false);
  });
});

describe("isBucketViewable", () => {
  it("true when EXPOSED with valid name", () => {
    expect(isBucketViewable({ bucketName: "my-bucket", status: "EXPOSED" })).toBe(true);
  });
  it("true when httpStatus 200 and valid name", () => {
    expect(isBucketViewable({ bucketName: "my-bucket", httpStatus: 200 })).toBe(true);
  });
  it("false when bucket name invalid", () => {
    expect(isBucketViewable({ bucketName: "BAD NAME", status: "EXPOSED" })).toBe(false);
  });
  it("false when status SECURE", () => {
    expect(isBucketViewable({ bucketName: "my-bucket", status: "SECURE", httpStatus: 403 })).toBe(false);
  });
  it("false when no positive signal", () => {
    expect(isBucketViewable({ bucketName: "my-bucket" })).toBe(false);
  });
});

describe("s3PublicUrl", () => {
  it("formats virtual-hosted URL", () => {
    expect(s3PublicUrl("my-bucket")).toBe("https://my-bucket.s3.amazonaws.com");
  });
});

describe("ViewInBrowserButton", () => {
  it("renders nothing when bucket not viewable", () => {
    const { container } = render(
      <ViewInBrowserButton bucketName="my-bucket" status="SECURE" />
    );
    expect(container).toBeEmptyDOMElement();
  });

  it("renders nothing for invalid bucket name even when EXPOSED", () => {
    const { container } = render(
      <ViewInBrowserButton bucketName="BAD NAME" status="EXPOSED" />
    );
    expect(container).toBeEmptyDOMElement();
  });

  it("renders anchor to S3 URL when EXPOSED", () => {
    render(<ViewInBrowserButton bucketName="my-bucket" status="EXPOSED" />);
    const a = screen.getByRole("link");
    expect(a).toHaveAttribute("href", "https://my-bucket.s3.amazonaws.com");
    expect(a).toHaveAttribute("target", "_blank");
    expect(a).toHaveAttribute("rel", "noopener noreferrer");
    expect(a).toHaveAccessibleName(/Open my-bucket/);
    expect(a.textContent).toContain("View in Browser");
  });

  it("renders 'Open' label for compact variant", () => {
    render(
      <ViewInBrowserButton bucketName="my-bucket" httpStatus={200} variant="compact" />
    );
    expect(screen.getByRole("link").textContent).toContain("Open");
  });

  it("omits text label entirely for iconOnly variant", () => {
    render(<ViewInBrowserButton bucketName="my-bucket" httpStatus={200} variant="iconOnly" />);
    const a = screen.getByRole("link");
    // The visible text content should be empty (only the SVG icon remains).
    expect(a.textContent?.trim()).toBe("");
  });

  it("uses custom label when provided", () => {
    render(
      <ViewInBrowserButton bucketName="my-bucket" status="EXPOSED" label="GO HERE" />
    );
    expect(screen.getByRole("link").textContent).toContain("GO HERE");
  });

  it("stops click event propagation", () => {
    const wrapperClick = vi.fn();
    render(
      <div onClick={wrapperClick}>
        <ViewInBrowserButton bucketName="my-bucket" status="EXPOSED" />
      </div>
    );
    // Prevent default to avoid jsdom navigation noise.
    fireEvent.click(screen.getByRole("link"), { detail: 1 });
    expect(wrapperClick).not.toHaveBeenCalled();
  });
});
