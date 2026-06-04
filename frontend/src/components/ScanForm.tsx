import { useMemo, useState } from "react";
import type { ScanProfile, ScanProfileOption } from "../types";
import { validateTargetInput } from "../utils/helpers";

type ScanFormProps = {
  targetInput: string;
  setTargetInput: (value: string) => void;
  scanProfile: ScanProfile;
  setScanProfile: (value: ScanProfile) => void;
  onScan: () => void;
  isScanning: boolean;
  options: ScanProfileOption[];
};

const GlobeIcon = ({ className }: { className?: string }) => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    className={className}
  >
    <circle cx="12" cy="12" r="10"></circle>
    <line x1="2" y1="12" x2="22" y2="12"></line>
    <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path>
  </svg>
);

const SettingsIcon = ({ className }: { className?: string }) => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    className={className}
  >
    <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.09a2 2 0 0 1-1-1.74v-.47a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.39a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" />
    <circle cx="12" cy="12" r="3" />
  </svg>
);

type StageInfo = {
  num: number;
  title: string;
  blurb: string;
};

const PIPELINE_STAGES: StageInfo[] = [
  {
    num: 1,
    title: "Active DNS + Chaos API",
    blurb: "Enumerate live subdomains via DNS brute-force and ProjectDiscovery Chaos.",
  },
  {
    num: 2,
    title: "Favicon Origin Hunt",
    blurb: "MMH3-hash the favicon and pivot through Shodan to find candidate origin IPs behind WAFs.",
  },
  {
    num: 3,
    title: "Passive DNS + Permutations",
    blurb: "Pull history from crt.sh / Wayback and generate bucket/subdomain permutations.",
  },
  {
    num: 4,
    title: "Fuzzing + JS Scraping",
    blurb: "Deterministic wordlist fuzzing and JavaScript scraping for hidden endpoints.",
  },
  {
    num: 5,
    title: "DNS + CNAME Hunting",
    blurb: "Resolve candidates and chase CNAME chains with wildcard-intersection filtering.",
  },
  {
    num: 6,
    title: "S3 Probing",
    blurb: "Actively probe AWS S3 buckets (and SNI-spoofed origin IPs) for public exposure.",
  },
  {
    num: 7,
    title: "Hybrid Risk Analysis",
    blurb: "Triage sampled files with static rules + Gemini LLM to score severity & sensitivity.",
  },
];

const PROFILE_RANGE: Record<ScanProfile, { from: number; to: number; hint: string }> = {
  passive: {
    from: 1,
    to: 3,
    hint: "Fastest. Read-only OSINT — no active requests against the target. Great for a first look.",
  },
  dryrun: {
    from: 1,
    to: 5,
    hint: "Generate all bucket candidates without actually probing them. Useful for reviewing targets before launching.",
  },
  full: {
    from: 1,
    to: 7,
    hint: "Complete pipeline — recon, active S3 probing, and AI-powered risk analysis. Longest runtime.",
  },
};

const StagesBrief = ({ scanProfile }: { scanProfile: ScanProfile }) => {
  const { from, to, hint } = PROFILE_RANGE[scanProfile];

  return (
    <div className="mt-4 border-t border-cyber-700/60 pt-4">
      <div className="flex items-center justify-between mb-2">
        <span className="text-[11px] font-semibold text-white tracking-wide uppercase">
          Pipeline Stages
        </span>
        <span className="text-[10px] font-mono text-cyber-accent">
          Running {from}–{to} of 7
        </span>
      </div>
      <p className="text-[11px] text-cyber-muted/80 leading-snug mb-3">{hint}</p>
      <ol className="space-y-1.5">
        {PIPELINE_STAGES.map((s) => {
          const active = s.num >= from && s.num <= to;
          return (
            <li
              key={s.num}
              className={`flex items-start gap-2 text-[11px] leading-snug rounded-md px-2 py-1 transition-colors ${
                active
                  ? "bg-cyber-900/60 border border-cyber-accent/20"
                  : "opacity-40"
              }`}
            >
              <span
                className={`mt-0.5 inline-flex items-center justify-center w-4 h-4 rounded-full text-[9px] font-mono font-bold ${
                  active
                    ? "bg-cyber-accent text-cyber-900"
                    : "bg-cyber-700 text-cyber-muted"
                }`}
              >
                {s.num}
              </span>
              <span className="flex-1">
                <span className={active ? "text-cyber-text font-semibold" : "text-cyber-muted"}>
                  {s.title}
                </span>
                <span className="text-cyber-muted/80"> — {s.blurb}</span>
              </span>
            </li>
          );
        })}
      </ol>
    </div>
  );
};

export default function ScanForm({
  targetInput,
  setTargetInput,
  scanProfile,
  setScanProfile,
  onScan,
  isScanning,
  options,
}: ScanFormProps) {
  const [isHovered, setIsHovered] = useState(false);
  const [submitAttempted, setSubmitAttempted] = useState(false);

  // Live validation — only surfaces once the user has tried to submit,
  // so we don't nag them while they're still typing.
  const validationError = useMemo(
    () => validateTargetInput(targetInput),
    [targetInput]
  );
  const showError = submitAttempted && validationError !== null;

  const handleSubmit = () => {
    setSubmitAttempted(true);
    if (validationError) return; // block scan, keep idle state
    onScan();
  };

  const handleInputChange = (next: string) => {
    setTargetInput(next);
    if (submitAttempted) {
      // Clear the red state as soon as the user starts correcting.
      setSubmitAttempted(false);
    }
  };

  const inputBorderClass = showError
    ? "ring-2 ring-red-500/60 border-red-500/60 shadow-[0_0_16px_rgba(239,68,68,0.18)]"
    : "border-cyber-700";

  return (
    <div className="p-8 max-w-5xl mx-auto space-y-12 animate-fade-in flex flex-col justify-center h-full min-h-[60vh]">
      <div className="text-center space-y-6">
        <div className="inline-flex items-center justify-center p-3 bg-cyber-800/50 rounded-full mb-4 border border-cyber-700 shadow-lg">
          <GlobeIcon className="w-8 h-8 text-cyber-accent" />
        </div>
        <h2 className="text-4xl md:text-5xl font-bold text-white tracking-tight">
          Target{" "}
          <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyber-accent to-blue-500">
            Acquisition
          </span>
        </h2>
        <p className="text-cyber-muted text-lg max-w-2xl mx-auto leading-relaxed">
          Enter a <span className="text-cyber-accent">domain</span> (e.g. company.com) or{" "}
          <span className="text-cyber-accent">bucket name(s)</span> to scan.
        </p>
      </div>

      <div
        className="relative max-w-2xl mx-auto w-full group"
        onMouseEnter={() => setIsHovered(true)}
        onMouseLeave={() => setIsHovered(false)}
      >
        <div
          className={`absolute -inset-1 bg-gradient-to-r from-cyber-accent to-blue-600 rounded-lg blur opacity-25 transition duration-1000 group-hover:duration-200 ${
            isHovered ? "opacity-60" : "opacity-25"
          }`}
        />
        <div
          className={`relative flex bg-cyber-900 rounded-lg border p-2 shadow-2xl transition-colors ${inputBorderClass}`}
        >
          <input
            type="text"
            value={targetInput}
            onChange={(e) => handleInputChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                handleSubmit();
              }
            }}
            placeholder="e.g. company.com or my-bucket-name"
            aria-invalid={showError}
            aria-describedby={showError ? "target-input-error" : undefined}
            className="flex-1 bg-transparent border-none text-cyber-text px-6 py-3 focus:ring-0 text-xl placeholder-cyber-700 font-mono tracking-wide"
          />
          <button
            onClick={handleSubmit}
            disabled={!targetInput.trim() || isScanning}
            className="sm:ml-2 px-8 py-3 bg-cyber-accent disabled:bg-cyber-700 disabled:text-cyber-muted disabled:cursor-not-allowed text-cyber-900 font-bold rounded hover:bg-cyber-dim transition-all shadow-lg hover:shadow-emerald-500/20 whitespace-nowrap"
          >
            INITIATE SCAN
          </button>
        </div>

        {showError && (
          <div
            id="target-input-error"
            role="alert"
            className="mt-3 flex items-start gap-2 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm text-red-300"
          >
            <svg
              className="w-4 h-4 mt-0.5 flex-shrink-0 text-red-400"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <circle cx="12" cy="12" r="10" />
              <line x1="12" y1="8" x2="12" y2="12" />
              <line x1="12" y1="16" x2="12.01" y2="16" />
            </svg>
            <span className="font-mono leading-snug">{validationError}</span>
          </div>
        )}
        <div className="mt-4 flex justify-center space-x-6 text-xs text-cyber-muted font-mono">
          <span className="flex items-center">
            <span className="w-1.5 h-1.5 rounded-full bg-green-500 mr-2"></span>
            DNS Resolution
          </span>
          <span className="flex items-center">
            <span className="w-1.5 h-1.5 rounded-full bg-blue-500 mr-2"></span>
            CNAME Analysis
          </span>
          <span className="flex items-center">
            <span className="w-1.5 h-1.5 rounded-full bg-purple-500 mr-2"></span>
            Pattern Inference
          </span>
        </div>
      </div>

      <div className="max-w-2xl mx-auto w-full">
        <div className="bg-cyber-800/40 border border-cyber-700 rounded-lg p-4 shadow-lg mb-4">
          <div className="flex items-center gap-2 mb-3">
            <SettingsIcon className="w-5 h-5 text-cyber-accent" />
            <span className="text-sm font-semibold text-white">Scan Profile</span>
          </div>
          <div className="grid grid-cols-3 gap-2">
            {options.map((opt) => (
              <button
                key={opt.value}
                onClick={() => setScanProfile(opt.value)}
                className={`relative rounded-lg border px-3 py-2.5 text-left transition-all ${
                  scanProfile === opt.value
                    ? "border-cyber-accent bg-cyber-accent/10 shadow-[0_0_12px_rgba(16,185,129,0.15)]"
                    : "border-cyber-700 bg-cyber-900/50 hover:border-cyber-700/80 hover:bg-cyber-800/40"
                }`}
              >
                <div className="flex items-center gap-2 mb-1">
                  <span
                    className={`block w-2 h-2 rounded-full ${
                      scanProfile === opt.value ? "bg-cyber-accent" : "bg-cyber-700"
                    }`}
                  />
                  <span
                    className={`text-xs font-bold tracking-wide ${
                      scanProfile === opt.value ? "text-cyber-accent" : "text-cyber-muted"
                    }`}
                  >
                    {opt.label}
                  </span>
                </div>
                <p className="text-[10px] text-cyber-muted/70 leading-snug pl-4">{opt.description}</p>
              </button>
            ))}
          </div>

          <StagesBrief scanProfile={scanProfile} />
        </div>
      </div>
    </div>
  );
}
