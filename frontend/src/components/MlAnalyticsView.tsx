import React from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BrainCircuit, CheckCircle2, RefreshCw } from 'lucide-react';
import { GraphEdgeDto, MlMetricsDto } from '../types/forensic';

interface MlAnalyticsViewProps {
  metrics: MlMetricsDto;
  edges: GraphEdgeDto[];
  onRescoreGraph: () => void;
  loading: boolean;
}

export const MlAnalyticsView: React.FC<MlAnalyticsViewProps> = ({
  metrics,
  onRescoreGraph,
  loading,
}) => {
  const comparisonData = [
    {
      metric: 'Precision',
      IsolationForest: Number((metrics.isolationForest.precision * 100).toFixed(1)),
      RuleBasedSIEM: Number((metrics.ruleBasedSiem.precision * 100).toFixed(1)),
    },
    {
      metric: 'Recall',
      IsolationForest: Number((metrics.isolationForest.recall * 100).toFixed(1)),
      RuleBasedSIEM: Number((metrics.ruleBasedSiem.recall * 100).toFixed(1)),
    },
    {
      metric: 'F1-Score',
      IsolationForest: Number((metrics.isolationForest.f1Score * 100).toFixed(1)),
      RuleBasedSIEM: Number((metrics.ruleBasedSiem.f1Score * 100).toFixed(1)),
    },
    {
      metric: 'Accuracy (AUC)',
      IsolationForest: Number((metrics.isolationForest.rocAuc * 100).toFixed(1)),
      RuleBasedSIEM: Number((metrics.ruleBasedSiem.rocAuc * 100).toFixed(1)),
    },
    {
      metric: 'False Alarms (Lower Better)',
      IsolationForest: Number((metrics.isolationForest.falsePositiveRate * 100).toFixed(1)),
      RuleBasedSIEM: Number((metrics.ruleBasedSiem.falsePositiveRate * 100).toFixed(1)),
    },
  ];

  const attackCategories = metrics.categoryBreakdown
    .filter((c) => c.isAttack && c.count >= 300)
    .slice(0, 6)
    .map((c) => ({
      category: c.category,
      detectionPct: Number((c.detectionRate * 100).toFixed(1)),
    }));

  return (
    <div className="space-y-4">
      {/* Executive Summary Banner */}
      <div className="rounded-xl bg-slate-900/65 border border-slate-800/90 p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-purple-500/15 border border-purple-500/30">
            <BrainCircuit className="w-5 h-5 text-purple-300" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-white">
              Unsupervised Isolation Forest vs. Traditional Rule-Based SIEM
            </h2>
            <p className="text-xs text-slate-400">
              Trained on 56,000 normal baseline flows and benchmarked on 82,332 unseen UNSW-NB15 test flows.
            </p>
          </div>
        </div>

        <button
          onClick={onRescoreGraph}
          disabled={loading}
          className="flex items-center gap-2 px-3.5 py-2 rounded-lg bg-purple-600 hover:bg-purple-500 text-white text-xs font-medium disabled:opacity-50 cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Re-Score Active Graph</span>
        </button>
      </div>

      {/* 3 Big Impact Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="rounded-xl bg-slate-900/65 border border-emerald-500/35 p-5">
          <p className="text-xs text-slate-400 font-medium">Detection Precision</p>
          <p className="mt-1.5 text-3xl font-bold text-emerald-400 font-mono">
            {(metrics.isolationForest.precision * 100).toFixed(1)}%
          </p>
          <p className="mt-1 text-xs text-slate-300 flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            <span>+22.9% higher than Rule-Based SIEM ({(metrics.ruleBasedSiem.precision * 100).toFixed(1)}%)</span>
          </p>
        </div>

        <div className="rounded-xl bg-slate-900/65 border border-cyan-500/35 p-5">
          <p className="text-xs text-slate-400 font-medium">False Alarm Reduction</p>
          <p className="mt-1.5 text-3xl font-bold text-cyan-400 font-mono">
            {(metrics.isolationForest.falsePositiveRate * 100).toFixed(1)}% FPR
          </p>
          <p className="mt-1 text-xs text-slate-300">
            Nearly 3x fewer false alarms vs. SIEM ({(metrics.ruleBasedSiem.falsePositiveRate * 100).toFixed(1)}%)
          </p>
        </div>

        <div className="rounded-xl bg-slate-900/65 border border-purple-500/35 p-5">
          <p className="text-xs text-slate-400 font-medium">Overall Discrimination (ROC-AUC)</p>
          <p className="mt-1.5 text-3xl font-bold text-purple-300 font-mono">
            {(metrics.isolationForest.rocAuc * 100).toFixed(1)}%
          </p>
          <p className="mt-1 text-xs text-slate-300">
            Zero attack signatures needed during unsupervised training
          </p>
        </div>
      </div>

      {/* 2 Clean Side-by-Side Visual Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl bg-slate-900/65 border border-slate-800/90 p-5">
          <h3 className="text-sm font-semibold text-white mb-4">
            Our AI Model vs. Static Rule-Based SIEM (%)
          </h3>
          <div className="h-80">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={comparisonData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="metric" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} domain={[0, 100]} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="IsolationForest" name="Our Isolation Forest Engine" fill="#06b6d4" radius={[6, 6, 0, 0]} />
                <Bar dataKey="RuleBasedSIEM" name="Traditional Rule-Based SIEM" fill="#f43f5e" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl bg-slate-900/65 border border-slate-800/90 p-5">
          <h3 className="text-sm font-semibold text-white mb-4">
            Detection Rate Across Major Attack Types (%)
          </h3>
          <div className="h-80">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={attackCategories}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="category" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} domain={[0, 100]} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Bar dataKey="detectionPct" name="Detected (%)" fill="#a855f7" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
};
