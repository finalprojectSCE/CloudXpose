import React, { useEffect, useRef } from "react";
import type { LogEntry } from "../types";
import { TerminalIcon } from "./Icons";

type SystemTerminalProps = {
  logs: LogEntry[];
};

export default function SystemTerminal({ logs }: SystemTerminalProps) {
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [logs]);

  return (
    <div className="h-64 bg-cyber-900/95 border-t border-cyber-700 flex flex-col font-mono text-sm shadow-[0_-5px_20px_rgba(0,0,0,0.5)] z-20">
      <div className="flex items-center justify-between px-4 py-2 bg-cyber-800/80 border-b border-cyber-700 backdrop-blur-sm">
        <span className="text-cyber-muted text-xs uppercase tracking-wider flex items-center font-bold">
          <TerminalIcon className="w-3.5 h-3.5 mr-2" />
          System Console
        </span>
        <div className="flex space-x-1.5">
          <div className="w-2.5 h-2.5 rounded-full bg-red-500/50 border border-red-500/30"></div>
          <div className="w-2.5 h-2.5 rounded-full bg-yellow-500/50 border border-yellow-500/30"></div>
          <div className="w-2.5 h-2.5 rounded-full bg-green-500/50 border border-green-500/30"></div>
        </div>
      </div>
      <div ref={scrollRef} className="flex-1 overflow-y-auto p-4 space-y-1.5 terminal-scroll bg-cyber-900/50">
        {logs.length === 0 && <div className="text-cyber-700 italic">No system activity...</div>}
        {logs.map((log, idx) => (
          <div key={idx} className="flex">
            <span className="text-cyber-700 mr-3 min-w-[85px]">[{log.timestamp}]</span>
            <span
              className={`mr-3 font-bold w-16 ${
                log.level === "INFO"
                  ? "text-blue-400"
                  : log.level === "WARN"
                  ? "text-yellow-400"
                  : log.level === "ERROR"
                  ? "text-red-400"
                  : "text-cyber-accent"
              }`}
            >
              {log.level}
            </span>
            <span className="text-cyber-text/90">{log.message}</span>
          </div>
        ))}
        <div className="animate-pulse text-cyber-accent mt-2">_</div>
      </div>
    </div>
  );
}
