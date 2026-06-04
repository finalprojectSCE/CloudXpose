import React from "react";

/**
 * Inline ExternalLink icon — visually matches `lucide-react`'s ExternalLink so
 * we stay consistent with the rest of the codebase (which uses inline SVGs
 * everywhere) and avoid pulling in a whole icon library for a single glyph.
 */
const ExternalLinkIcon = ({
  className = "w-3.5 h-3.5",
}: {
  className?: string;
}) => (
  <svg
    className={className}
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
    <polyline points="15 3 21 3 21 9" />
    <line x1="10" y1="14" x2="21" y2="3" />
  </svg>
);

/**
 * Strict AWS S3 DNS-compatible bucket name check.
 *   • 3–63 chars total
 *   • lowercase letters, digits, dots, or hyphens
 *   • must start AND end with an alphanumeric
 *   • no consecutive dots (".." is invalid for DNS-style addressing)
 *
 * We use this as a defense-in-depth check before injecting the bucket name
 * into a URL — so a malformed or maliciously crafted name (e.g. one
 * containing "/", spaces, or "..") can never break out of the host.
 */
const VALID_BUCKET_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

export function isValidBucketName(name: string | null | undefined): name is string {
  if (!name) return false;
  if (!VALID_BUCKET_RE.test(name)) return false;
  if (name.includes("..")) return false;
  return true;
}

/**
 * A bucket is "publicly viewable" when the scanner explicitly marked it as
 * EXPOSED *or* the live HTTP probe returned 200 OK. We deliberately fail
 * closed on null/unknown values so we never link out to a bucket that isn't
 * confirmed reachable.
 */
export function isBucketViewable(opts: {
  bucketName?: string | null;
  status?: string | null;
  httpStatus?: number | null;
}): opts is { bucketName: string; status?: string | null; httpStatus?: number | null } {
  const { bucketName, status, httpStatus } = opts;
  if (!isValidBucketName(bucketName)) return false;
  return status === "EXPOSED" || httpStatus === 200;
}

export function s3PublicUrl(bucketName: string): string {
  return `https://${bucketName}.s3.amazonaws.com`;
}

type Variant = "default" | "compact" | "iconOnly";

export interface ViewInBrowserButtonProps {
  bucketName?: string | null;
  status?: string | null;
  httpStatus?: number | null;
  variant?: Variant;
  className?: string;
  /**
   * Optional override label. Defaults to "View in Browser" / "Open" depending
   * on variant.
   */
  label?: string;
}

/**
 * Cyber-themed "View in Browser" link that deep-links to a publicly exposed
 * S3 bucket via its standard virtual-hosted URL
 * (`https://<bucket>.s3.amazonaws.com`).
 *
 * Renders **nothing** when the bucket isn't confirmed exposed, so the parent
 * doesn't need a guard around it — drop it next to the bucket name and it
 * appears only when it should.
 */
export default function ViewInBrowserButton({
  bucketName,
  status,
  httpStatus,
  variant = "default",
  className = "",
  label,
}: ViewInBrowserButtonProps) {
  if (!isBucketViewable({ bucketName, status, httpStatus })) return null;

  const url = s3PublicUrl(bucketName as string);
  const aria = `Open ${bucketName} in a new tab (${url})`;
  const text = label ?? (variant === "compact" ? "Open" : "View in Browser");

  const base = [
    "inline-flex items-center gap-1.5 rounded-md font-mono whitespace-nowrap",
    "border border-cyber-accent/40 bg-cyber-accent/10 text-cyber-accent",
    "hover:bg-cyber-accent/20 hover:border-cyber-accent hover:text-white",
    "hover:shadow-[0_0_10px_rgba(16,185,129,0.45)]",
    "active:scale-[0.97] transition-all duration-150",
    "focus:outline-none focus-visible:ring-2 focus-visible:ring-cyber-accent/60",
    "focus-visible:ring-offset-2 focus-visible:ring-offset-cyber-900",
  ].join(" ");

  const sizing =
    variant === "iconOnly"
      ? "p-1"
      : variant === "compact"
      ? "px-1.5 py-0.5 text-[10px]"
      : "px-2.5 py-1 text-xs";

  const iconSize = variant === "default" ? "w-3.5 h-3.5" : "w-3 h-3";

  return (
    <a
      href={url}
      target="_blank"
      rel="noopener noreferrer"
      title={aria}
      aria-label={aria}
      onClick={(e) => e.stopPropagation()}
      className={`${base} ${sizing} ${className}`.trim()}
    >
      <ExternalLinkIcon className={iconSize} />
      {variant !== "iconOnly" && <span>{text}</span>}
    </a>
  );
}
