import React from "react";
import type { ScanProfile, ScanProfileOption, WsScanHit } from "../types";

type LiveTerminalProps = {
  scanProfile: ScanProfile;
  scanProfileOptions: ScanProfileOption[];
  progress: number;
  liveLogs: string[];
  liveHits: WsScanHit[];
  modeDescription: string;
  onStopScan: () => void;
};

export default function LiveTerminal({
  scanProfile,
  scanProfileOptions,
  progress,
  liveLogs,
  liveHits,
  modeDescription,
  onStopScan,
}: LiveTerminalProps) {
  return (
    <div className="p-8 max-w-6xl mx-auto space-y-6 animate-fade-in">
      <div className="bg-cyber-800/40 border border-cyber-700 rounded-xl p-6">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-xl font-bold text-white">
            Running Recon Pipeline
            <span className="ml-2 text-cyber-accent text-sm font-mono">
              [{scanProfileOptions.find((o) => o.value === scanProfile)?.label || "Full Scan"}]
            </span>
          </h3>
          <span className="text-cyber-muted text-sm font-mono">{Math.round(progress)}%</span>
        </div>
        <div className="h-3 w-full bg-cyber-900/70 rounded-full border border-cyber-700/50 overflow-hidden">
          <div
            className="h-full bg-gradient-to-r from-cyber-accent to-blue-500 transition-all duration-300"
            style={{ width: `${Math.max(2, Math.min(100, progress))}%` }}
          />
        </div>
        <p className="text-cyber-muted font-mono text-xs mt-3">{modeDescription}</p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <div className="bg-black border border-cyber-700 rounded-xl p-4 h-[360px] overflow-y-auto font-mono text-xs">
          <div className="text-cyber-accent mb-2">LIVE TERMINAL</div>
          {liveLogs.length === 0 ? (
            <div className="text-cyber-muted">Waiting for stage updates...</div>
          ) : (
            liveLogs.map((line, idx) => (
              <div key={idx} className="text-green-300/90 leading-6">
                {line}
              </div>
            ))
          )}
        </div>

        <div className="bg-cyber-900/60 border border-cyber-700 rounded-xl p-4 h-[360px] overflow-y-auto">
          <div className="text-cyber-accent mb-3 font-semibold">LIVE FINDINGS (200/403)</div>
          {liveHits.length === 0 ? (
            <div className="text-cyber-muted text-sm">No actionable hits yet.</div>
          ) : (
            <div className="space-y-2">
              {liveHits.map((hit, idx) => (
                <div key={`${hit.bucket}-${idx}`} className="rounded-md border border-red-500/30 bg-red-500/10 p-3">
                  <div className="text-red-300 font-mono text-sm">{hit.bucket}</div>
                  <div className="text-xs text-cyber-muted mt-1">
                    HTTP {hit.status} • {hit.status_text || "HIT"} • {hit.discoverySource || "Fuzzing"}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="flex items-center gap-3 text-sm text-cyber-muted">
        <div className="w-2 h-2 rounded-full bg-cyber-accent animate-pulse" />
        <span>Streaming updates over WebSocket...</span>
        <button
          onClick={onStopScan}
          className="ml-auto px-4 py-2 rounded bg-red-600/80 hover:bg-red-500 text-white border border-red-400/40 transition-colors"
        >
          STOP SCAN
        </button>
      </div>
    </div>
  );
}
