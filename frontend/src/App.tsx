import { useState } from "react";
import { Routes, Route, useNavigate, useLocation } from "react-router-dom";
import SidebarItem from "./components/SidebarItem";
import SystemTerminal from "./components/SystemTerminal";
import { BarChartIcon, SearchIcon, ShieldIcon, UsersIcon } from "./components/Icons";
import AboutPanel from "./views/AboutPanel";
import DashboardPanel from "./views/DashboardPanel";
import EvaluationPanel from "./views/EvaluationPanel";
import ReconPanel, { SCAN_PROFILE_OPTIONS } from "./views/ReconPanel";
import { executeScanFlow } from "./utils/helpers";
import type { LiveScanCallbacks, LogEntry, ScanProfile, ScanResult } from "./types";

const App = () => {
  const navigate = useNavigate();
  const { pathname } = useLocation();

  const isReconPage = pathname === "/" || pathname === "/recon";

  const [logs, setLogs] = useState<LogEntry[]>([
    { timestamp: new Date().toLocaleTimeString(), level: "INFO", message: "System initialized." },
  ]);

  const addLog = (level: LogEntry["level"], message: string) => {
    setLogs((prev) => [...prev, { timestamp: new Date().toLocaleTimeString(), level, message }]);
  };

  const handleStartScan = async (
    targetInput: string,
    scanProfile: ScanProfile = "full",
    callbacks?: LiveScanCallbacks
  ): Promise<ScanResult> => {
    try {
      const profileLabel = SCAN_PROFILE_OPTIONS.find((o) => o.value === scanProfile)?.label || scanProfile;
      return await executeScanFlow({ targetInput, scanProfile, callbacks, addLog, scanProfileLabel: profileLabel });
    } catch (err: any) {
      if (err?.name === "AbortError") throw err;
      console.error(err);
      const msg = err?.message || "Scan failed";
      addLog("WARN", msg);
      throw err;
    }
  };

  return (
    <div className="relative flex min-h-screen w-full bg-cyber-900 text-cyber-text overflow-x-hidden selection:bg-cyber-accent/30 selection:text-white">
      <div className="w-64 bg-gradient-to-b from-cyber-900 via-cyber-900 to-black border-r border-cyber-700 flex flex-col z-30 shadow-2xl">
        <div className="p-4 border-b border-cyber-700/50">
          <button
            onClick={() => navigate("/")}
            className="group w-full flex items-center justify-center rounded-lg bg-transparent p-2 transition-transform focus:outline-none focus-visible:ring-2 focus-visible:ring-cyber-accent/60"
            aria-label="CloudXpose — go to home"
            title="CloudXpose"
          >
            <img
              src="/logo.png"
              alt="CloudXpose"
              className="h-24 w-auto object-contain transition-transform duration-300 group-hover:scale-[1.03]"
              draggable={false}
            />
          </button>
        </div>
        <nav className="py-6 space-y-1 px-3">
          <SidebarItem icon={ShieldIcon} label="Dashboard" active={pathname === "/dashboard"} onClick={() => navigate("/dashboard")} />
          <SidebarItem icon={SearchIcon} label="Intelligent Recon" active={pathname === "/" || pathname === "/recon"} onClick={() => navigate("/")} />
          <SidebarItem icon={BarChartIcon} label="Evaluation" active={pathname === "/evaluation"} onClick={() => navigate("/evaluation")} />
          <SidebarItem icon={UsersIcon} label="About Us" active={pathname === "/about"} onClick={() => navigate("/about")} />
        </nav>
      </div>

      <div className="flex-1 flex flex-col min-w-0 bg-[#0b1121] relative">
        <div className="absolute top-0 left-0 w-full h-full overflow-hidden pointer-events-none">
          <div className="absolute top-0 right-0 w-[500px] h-[500px] bg-cyber-accent/5 rounded-full blur-[100px] -translate-y-1/2 translate-x-1/2"></div>
          <div className="absolute bottom-0 left-0 w-[500px] h-[500px] bg-blue-600/5 rounded-full blur-[100px] translate-y-1/2 -translate-x-1/2"></div>
        </div>
        <main className="flex-1 relative z-10 scrollbar-hide flex flex-col overflow-y-auto">
          <Routes>
            <Route path="/" element={<ReconPanel onStartScan={handleStartScan} />} />
            <Route path="/recon" element={<ReconPanel onStartScan={handleStartScan} />} />
            <Route path="/dashboard" element={<DashboardPanel />} />
            <Route path="/evaluation" element={<EvaluationPanel />} />
            <Route path="/about" element={<AboutPanel />} />
          </Routes>
          <div className="flex-grow"></div>
        </main>
        {isReconPage && <SystemTerminal logs={logs} />}
        <footer className="w-full py-4 text-center border-t border-cyber-700/30 bg-cyber-900/40 backdrop-blur-sm">
          <p className="text-xs text-cyber-muted font-mono opacity-60">Created By Bar Alon &amp; Matan Michaeli</p>
        </footer>
      </div>
    </div>
  );
};

export default App;
