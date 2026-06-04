import React from "react";

type SidebarItemProps = {
  icon: React.ComponentType<{ className?: string }>;
  label: string;
  active: boolean;
  onClick: () => void;
};

export default function SidebarItem({ icon: Icon, label, active, onClick }: SidebarItemProps) {
  return (
    <button
      onClick={onClick}
      className={`w-full flex items-center space-x-3 px-4 py-3 transition-all duration-200 group relative overflow-hidden ${
        active
          ? "text-cyber-accent bg-cyber-800/50 border-r-2 border-cyber-accent"
          : "text-cyber-muted hover:text-cyber-text hover:bg-cyber-800/30"
      }`}
    >
      {active && <div className="absolute inset-0 bg-gradient-to-r from-cyber-accent/10 to-transparent opacity-50" />}
      <Icon className={`w-5 h-5 relative z-10 ${active ? "drop-shadow-[0_0_5px_rgba(16,185,129,0.5)]" : ""}`} />
      <span className="font-medium text-sm tracking-wide relative z-10">{label}</span>
    </button>
  );
}
