import { useEffect, useRef, useState } from "react";
import { API_BASE } from "../utils/helpers";
import type { ReportFormat } from "../types";

type ReportDownloadButtonProps = {
  markdown: string;
  domain: string;
  disabled?: boolean;
  label?: string;
  align?: "left" | "right";
};

type FormatOption = {
  value: ReportFormat;
  label: string;
  hint: string;
};

const FORMAT_OPTIONS: FormatOption[] = [
  { value: "pdf", label: "PDF", hint: "Portable document — best for sharing" },
  { value: "docx", label: "WORD", hint: "Microsoft Word (.docx) — editable" },
  { value: "txt", label: "TXT", hint: "Plain text — universally readable" },
  { value: "md", label: "MD", hint: "Markdown source — keeps formatting" },
];

const DownloadIcon = ({ className }: { className?: string }) => (
  <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={className}>
    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
    <polyline points="7 10 12 15 17 10" />
    <line x1="12" y1="15" x2="12" y2="3" />
  </svg>
);

const ChevronIcon = ({ className }: { className?: string }) => (
  <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={className}>
    <polyline points="6 9 12 15 18 9" />
  </svg>
);

export default function ReportDownloadButton({
  markdown,
  domain,
  disabled,
  label = "Download Executive Summary",
  align = "right",
}: ReportDownloadButtonProps) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState<ReportFormat | null>(null);
  const [error, setError] = useState<string | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);

  const hasContent = !!(markdown && markdown.trim().length > 0);
  const isDisabled = disabled || !hasContent;

  useEffect(() => {
    if (!open) return;
    const onClick = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("mousedown", onClick);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("mousedown", onClick);
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const download = async (fmt: ReportFormat) => {
    if (isDisabled || busy) return;
    setBusy(fmt);
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/reports/download`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ markdown, fmt, domain: domain || "report" }),
      });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(text || `Download failed (${res.status})`);
      }
      const blob = await res.blob();
      const disposition = res.headers.get("Content-Disposition") || "";
      const match = /filename="?([^"]+)"?/i.exec(disposition);
      const filename = match?.[1] || `executive_summary.${fmt}`;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setOpen(false);
    } catch (e: any) {
      setError(e?.message || "Download failed");
    } finally {
      setBusy(null);
    }
  };

  return (
    <div ref={containerRef} className="relative inline-block">
      <button
        type="button"
        onClick={() => !isDisabled && setOpen((v) => !v)}
        disabled={isDisabled}
        title={isDisabled ? "No executive summary available yet" : "Download executive summary"}
        className={`inline-flex items-center gap-2 px-3 py-2 rounded-md border text-xs font-semibold transition-colors ${
          isDisabled
            ? "border-cyber-700/40 bg-cyber-800/30 text-cyber-muted/60 cursor-not-allowed"
            : "border-cyber-accent/50 bg-cyber-accent/10 text-cyber-accent hover:bg-cyber-accent/20"
        }`}
      >
        <DownloadIcon className="w-4 h-4" />
        <span>{label}</span>
        <ChevronIcon className={`w-3.5 h-3.5 transition-transform ${open ? "rotate-180" : ""}`} />
      </button>

      {open && !isDisabled && (
        <div
          className={`absolute z-30 mt-2 w-64 rounded-lg border border-cyber-700 bg-cyber-900/95 shadow-2xl backdrop-blur-sm overflow-hidden ${
            align === "right" ? "right-0" : "left-0"
          }`}
        >
          <div className="px-3 py-2 text-[10px] uppercase tracking-wider text-cyber-muted border-b border-cyber-700/60 bg-cyber-800/40">
            Choose Format
          </div>
          <ul className="py-1">
            {FORMAT_OPTIONS.map((opt) => {
              const isBusy = busy === opt.value;
              return (
                <li key={opt.value}>
                  <button
                    type="button"
                    onClick={() => download(opt.value)}
                    disabled={!!busy}
                    className="w-full text-left px-3 py-2 hover:bg-cyber-800/60 disabled:opacity-60 disabled:cursor-not-allowed transition-colors"
                  >
                    <div className="flex items-center justify-between gap-3">
                      <span className="text-sm font-semibold text-cyber-text">{opt.label}</span>
                      {isBusy ? (
                        <span className="w-3.5 h-3.5 border-2 border-cyber-accent border-t-transparent rounded-full animate-spin" />
                      ) : (
                        <DownloadIcon className="w-3.5 h-3.5 text-cyber-muted" />
                      )}
                    </div>
                    <div className="text-[11px] text-cyber-muted leading-tight mt-0.5">{opt.hint}</div>
                  </button>
                </li>
              );
            })}
          </ul>
          {error && (
            <div className="px-3 py-2 text-[11px] text-red-300 bg-red-500/10 border-t border-red-500/30 break-words">
              {error}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
