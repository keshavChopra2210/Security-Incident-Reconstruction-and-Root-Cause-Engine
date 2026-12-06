import React from 'react';
import { Activity, AlertTriangle, Crosshair, ShieldCheck } from 'lucide-react';
import { GraphStatsDto, IncidentSummaryDto } from '../types/forensic';

interface KpiStripProps {
  stats: GraphStatsDto;
  incidents: IncidentSummaryDto[];
}

export const KpiStrip: React.FC<KpiStripProps> = ({ stats, incidents }) => {
  const topPz = incidents[0]?.topPatientZero || 'No active alert';
  const topConf = incidents[0] ? `${(incidents[0].confidence * 100).toFixed(0)}% confidence` : 'Awaiting attack trace';

  const cards = [
    {
      label: 'Events Analyzed',
      value: stats.totalEvents.toString(),
      sub: `Across ${stats.totalEntities} connected entities`,
      icon: <Activity className="w-4 h-4 text-cyan-400" />,
      border: 'border-slate-800/90',
    },
    {
      label: 'Threats Flagged',
      value: stats.anomalousEvents.toString(),
      sub: 'Scored by Isolation Forest AI',
      icon: <AlertTriangle className="w-4 h-4 text-rose-400" />,
      border: stats.anomalousEvents > 0 ? 'border-rose-500/35' : 'border-slate-800/90',
    },
    {
      label: 'Root Cause (Patient Zero)',
      value: topPz,
      sub: topConf,
      icon: <Crosshair className="w-4 h-4 text-amber-400" />,
      border: incidents.length > 0 ? 'border-amber-500/35' : 'border-slate-800/90',
      highlight: true,
    },
    {
      label: 'Tamper Protection',
      value: stats.merkleVerified ? 'Verified' : 'Tampered!',
      sub: stats.merkleVerified ? 'SHA-256 Merkle chain intact' : 'Log modification detected',
      icon: <ShieldCheck className={`w-4 h-4 ${stats.merkleVerified ? 'text-emerald-400' : 'text-rose-400'}`} />,
      border: stats.merkleVerified ? 'border-emerald-500/30' : 'border-rose-500/50 bg-rose-950/20',
    },
  ];

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
      {cards.map((c) => (
        <div
          key={c.label}
          className={`rounded-xl bg-slate-900/65 border ${c.border} px-4 py-3.5 flex items-center justify-between gap-3`}
        >
          <div className="min-w-0">
            <p className="text-xs text-slate-400 font-medium">{c.label}</p>
            <p
              className={`mt-1 text-xl font-semibold tracking-tight truncate ${
                c.highlight ? 'font-mono text-base text-amber-300' : 'text-white'
              }`}
              title={c.value}
            >
              {c.value}
            </p>
            <p className="mt-0.5 text-[11px] text-slate-400 truncate">{c.sub}</p>
          </div>
          <div className="p-2.5 rounded-xl bg-slate-950/80 border border-slate-800 shrink-0">{c.icon}</div>
        </div>
      ))}
    </div>
  );
};
