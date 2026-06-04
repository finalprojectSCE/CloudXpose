import { useRef, useState } from "react";
import ScanForm from "../components/ScanForm";
import LiveTerminal from "../components/LiveTerminal";
import ResultsDashboard from "../components/ResultsDashboard";
import { parseTargetInput } from "../utils/helpers";
import type {
  LiveScanCallbacks,
  ScanProfile,
  ScanProfileOption,
  ScanResult,
  WsScanHit,
} from "../types";

export const SCAN_PROFILE_OPTIONS: ScanProfileOption[] = [
  {
    value: "full",
    label: "Full Scan",
    description: "All 7 stages — recon + S3 probing + AI risk analysis",
  },
  {
    value: "passive",
    label: "Passive Recon",
    description: "Stages 1-3 — subdomain & passive DNS discovery only",
  },
  {
    value: "dryrun",
    label: "Dry-Run",
    description: "Stages 1-5 — generate bucket candidates, skip probing",
  },
];

type ReconPanelProps = {
  onStartScan: (
    targetInput: string,
    scanProfile: ScanProfile,
    callbacks?: LiveScanCallbacks
  ) => Promise<ScanResult>;
};

export default function ReconPanel({ onStartScan }: ReconPanelProps) {
  const [targetInput, setTargetInput] = useState("");
  const [scanProfile, setScanProfile] = useState<ScanProfile>("full");
  const [isScanning, setIsScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [liveLogs, setLiveLogs] = useState<string[]>([]);
  const [liveHits, setLiveHits] = useState<WsScanHit[]>([]);
  const [result, setResult] = useState<ScanResult | null>(null);
  const cancelScanRef = useRef<(() => void) | null>(null);

  const handleScan = async () => {
    const input = targetInput.trim();
    if (!input) return;
    setIsScanning(true);
    setProgress(0);
    setLiveLogs([]);
    setLiveHits([]);
    setResult(null);

    const appendLogDedup = (message: string) => {
      if (!message) return;
      setLiveLogs((prev) => {
        const trimmed = message.trim();
        if (prev.length > 0 && prev[prev.length - 1].trim() === trimmed) return prev;
        return [...prev.slice(-299), message];
      });
    };

    try {
      const data = await onStartScan(input, scanProfile, {
        onProgress: (percent, message) => {
          setProgress(percent);
          appendLogDedup(message);
        },
        onLiveLog: (message) => {
          appendLogDedup(message);
        },
        onHit: (hit) => {
          setLiveHits((prev) => [hit, ...prev.filter((h) => h.bucket !== hit.bucket)].slice(0, 200));
        },
        onRegisterCancel: (cancel) => {
          cancelScanRef.current = cancel;
        },
      });
      setProgress(100);
      setResult(data);
    } catch (e) {
      const isAbort = (e as any)?.name === "AbortError";
      if (!isAbort) console.error(e);
    } finally {
      cancelScanRef.current = null;
      setIsScanning(false);
    }
  };

  const handleStopScan = () => {
    cancelScanRef.current?.();
    cancelScanRef.current = null;
    setIsScanning(false);
    setLiveLogs((prev) => [...prev.slice(-299), "Scan stopped by user."]);
  };

  if (isScanning) {
    const modeDescription = parseTargetInput(targetInput).isDomain
      ? `Live scan on ${parseTargetInput(targetInput).domain}`
      : `Direct probe mode: ${targetInput.trim()}`;

    return (
      <LiveTerminal
        scanProfile={scanProfile}
        scanProfileOptions={SCAN_PROFILE_OPTIONS}
        progress={progress}
        liveLogs={liveLogs}
        liveHits={liveHits}
        modeDescription={modeDescription}
        onStopScan={handleStopScan}
      />
    );
  }

  if (result) {
    return <ResultsDashboard result={result} onStartNewScan={() => setResult(null)} />;
  }

  return (
    <ScanForm
      targetInput={targetInput}
      setTargetInput={setTargetInput}
      scanProfile={scanProfile}
      setScanProfile={setScanProfile}
      onScan={handleScan}
      isScanning={isScanning}
      options={SCAN_PROFILE_OPTIONS}
    />
  );
}
