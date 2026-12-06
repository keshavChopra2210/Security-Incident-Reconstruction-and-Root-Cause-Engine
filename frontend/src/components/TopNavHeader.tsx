import React from 'react';
import {
  Activity,
  BarChart3,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { HealthStatusDto } from '../types/forensic';

export type ActiveTab = 'graph' | 'ml' | 'merkle' | 'ingest';

interface TopNavHeaderProps {
  activeTab: ActiveTab;
  setActiveTab: (tab: ActiveTab) => void;
  demoMode: boolean;
  setDemoMode: (val: boolean) => void;
  health: HealthStatusDto | null;
  merkleRoot: string | null;
  merkleVerified: boolean;
  loading: boolean;
  onReplayApt: () => void;
  onReplayUnsw: () => void;
  onClearGraph: () => void;
  onRefresh: () => void;
}

export const TopNavHeader: React.FC<TopNavHeaderProps> = ({
  activeTab,
  setActiveTab,
  demoMode,
  setDemoMode,
  health,
  merkleVerified,
  loading,
  onReplayApt,
  onReplayUnsw,
  onClearGraph,
}) => {
  const tabs: Array<{ id: ActiveTab; label: string; icon: React.ReactNode }> = [
    { id: 'graph', label: 'Incident Graph', icon: <Activity className="w-4 h-4" /> },
    { id: 'ml', label: 'AI vs. SIEM', icon: <BarChart3 className="w-4 h-4" /> },
    { id: 'merkle', label: 'Log Integrity', icon: <ShieldCheck className="w-4 h-4" /> },
    { id: 'ingest', label: 'Test Custom Log', icon: <Terminal className="w-4 h-4" /> },
  ];

  const allLive = !demoMode && health?.backend === 'UP';

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur-md">
      <div className="max-w-[1480px] mx-auto px-5 py-3 flex flex-wrap items-center justify-between gap-4">
        {/* Clean Brand */}
        <div className="flex items-center gap-3">
          <div className="h-9 w-9 rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
            <ShieldAlert className="w-5 h-5 text-white" />
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight text-white">
              ChronosTrace
            </h1>
            <p className="text-[11px] text-slate-400">
              AI Security Incident &amp; Root Cause Engine
            </p>
          </div>
        </div>

        {/* Centered Navigation */}
        <nav className="flex flex-wrap items-center gap-1 bg-slate-900/90 p-1 rounded-xl border border-slate-800">
          {tabs.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-medium transition cursor-pointer ${
                  active
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/35'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {tab.icon}
                <span>{tab.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Clean Action & Status Controls */}
        <div className="flex items-center gap-2.5">
          <button
            onClick={() => setDemoMode(!demoMode)}
            className={`flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs border transition cursor-pointer ${
              !merkleVerified
                ? 'bg-rose-500/15 border-rose-500/40 text-rose-300'
                : allLive
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                  : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
            }`}
            title="Click to switch between Live Backend and Offline Demo Mode"
          >
            <span
              className={`h-2 w-2 rounded-full ${
                !merkleVerified
                  ? 'bg-rose-400 animate-ping'
                  : allLive
                    ? 'bg-emerald-400 animate-pulse'
                    : 'bg-amber-400'
              }`}
            />
            <span>
              {!merkleVerified
                ? 'Tamper Alert'
                : allLive
                  ? health?.neo4jConnected
                    ? 'Live · Neo4j + AI'
                    : 'Live Engine'
                  : 'Demo Mode'}
            </span>
          </button>

          <button
            onClick={onReplayApt}
            disabled={loading}
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-medium bg-cyan-600 hover:bg-cyan-500 text-white shadow-sm shadow-cyan-600/25 disabled:opacity-50 transition cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Load Attack Demo</span>
          </button>

          <button
            onClick={onReplayUnsw}
            disabled={loading}
            className="hidden sm:flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-700 disabled:opacity-50 transition cursor-pointer"
          >
            <span>+ UNSW Logs</span>
          </button>

          <button
            onClick={onClearGraph}
            disabled={loading}
            className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-rose-300 border border-slate-800 transition cursor-pointer"
            title="Clear graph & reset"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </header>
  );
};
