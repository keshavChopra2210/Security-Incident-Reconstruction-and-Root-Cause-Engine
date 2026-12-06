import React from 'react';
import {
  Bot,
  Crosshair,
  Download,
  GitBranch,
  Info,
  ShieldAlert,
} from 'lucide-react';
import {
  GraphEdgeDto,
  GraphNodeDto,
  IncidentAnalysisResponse,
  IncidentSummaryDto,
} from '../types/forensic';
import {
  exportForensicReportHtml,
  formatUtcTime,
  severityBadgeClass,
} from '../utils/forensicHelpers';

interface InspectorAndRootCausePanelProps {
  incidents: IncidentSummaryDto[];
  selectedTarget: string;
  onSelectTarget: (targetNode: string) => void;
  analysis: IncidentAnalysisResponse | null;
  selectedNode: GraphNodeDto | null;
  selectedEdge: GraphEdgeDto | null;
  merkleRoot: string | null;
}

export const InspectorAndRootCausePanel: React.FC<InspectorAndRootCausePanelProps> = ({
  incidents,
  selectedTarget,
  onSelectTarget,
  analysis,
  selectedNode,
  selectedEdge,
  merkleRoot,
}) => {
  const topCandidate = analysis?.rankedRootCauses?.[0] || null;

  return (
    <div className="flex flex-col gap-3.5 h-[640px] overflow-y-auto pr-0.5">
      {/* Click-to-Inspect Card (only shown when user clicks a node/edge) */}
      {(selectedNode || selectedEdge) && (
        <div className="rounded-xl bg-slate-900/90 border border-cyan-500/40 p-4 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Info className="w-4 h-4 text-cyan-400" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
                {selectedNode ? 'Selected Entity' : 'Selected Event'}
              </h3>
            </div>
            {selectedEdge && (
              <span className={`text-[10px] px-2 py-0.5 rounded font-mono ${severityBadgeClass(selectedEdge.severity)}`}>
                Risk {(selectedEdge.anomalyScore * 100).toFixed(0)}% · {selectedEdge.severity}
              </span>
            )}
          </div>

          {selectedNode && (
            <div className="space-y-2.5 text-xs">
              <div className="font-mono text-sm text-white break-all">{selectedNode.name}</div>
              <div className="flex items-center justify-between text-slate-400 text-[11px]">
                <span>Role: <strong className="text-slate-200">{selectedNode.entityType.replace('_', ' ')}</strong></span>
                <span>Connections: <strong className="text-slate-200">{selectedNode.inDegree + selectedNode.outDegree}</strong></span>
              </div>
              <button
                onClick={() => onSelectTarget(selectedNode.name)}
                className="w-full py-1.5 px-3 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium flex items-center justify-center gap-1.5 cursor-pointer"
              >
                <Crosshair className="w-3.5 h-3.5" />
                <span>Trace Root Cause Here</span>
              </button>
            </div>
          )}

          {selectedEdge && (
            <div className="space-y-1.5 text-xs">
              <div className="font-mono text-slate-200 bg-slate-950/70 p-2 rounded-lg border border-slate-800 break-all">
                {selectedEdge.source} → <span className="text-amber-300">{selectedEdge.relationship}</span> → {selectedEdge.target}
              </div>
              <div className="text-[11px] text-slate-400 flex items-center justify-between">
                <span>Stage: <strong className="text-rose-300">{selectedEdge.mitreTactic}</strong></span>
                <span>{formatUtcTime(selectedEdge.timestamp)}</span>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Flagged Incidents Selector */}
      <div className="rounded-xl bg-slate-900/65 border border-slate-800/90 p-4">
        <div className="flex items-center justify-between gap-2 mb-2.5">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-400" />
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Flagged Incidents
            </h3>
          </div>
          <span className="text-[11px] text-slate-400">{incidents.length} found</span>
        </div>

        <div className="flex flex-col gap-2">
          {incidents.length === 0 ? (
            <p className="text-xs text-slate-400">No active incidents detected.</p>
          ) : (
            incidents.slice(0, 4).map((inc) => {
              const active = inc.targetNode === selectedTarget;
              return (
                <button
                  key={inc.targetNode}
                  onClick={() => onSelectTarget(inc.targetNode)}
                  className={`w-full text-left px-3 py-2 rounded-lg border transition cursor-pointer ${
                    active
                      ? 'bg-rose-950/35 border-rose-500/50'
                      : 'bg-slate-950/50 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs text-white font-semibold truncate">
                      Target: {inc.targetNode}
                    </span>
                    <span className={`text-[10px] px-1.5 py-0.5 rounded font-mono ${severityBadgeClass(inc.severity)}`}>
                      {(inc.confidence * 100).toFixed(0)}% conf
                    </span>
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-400 truncate">
                    Started at <span className="text-amber-300 font-mono">{inc.topPatientZero}</span> ({inc.hopCount} step{inc.hopCount > 1 ? 's' : ''})
                  </p>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Root Cause Storyline & AI Briefing */}
      {analysis && (
        <div className="rounded-xl bg-slate-900/65 border border-slate-800/90 p-4 space-y-3.5 flex-1">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <GitBranch className="w-4 h-4 text-amber-400" />
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                Root Cause Storyline
              </h3>
            </div>
            <button
              onClick={() => exportForensicReportHtml(analysis, merkleRoot)}
              className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] text-slate-200 cursor-pointer"
            >
              <Download className="w-3 h-3" />
              <span>Export Report</span>
            </button>
          </div>

          {topCandidate ? (
            <>
              {/* Hero Patient Zero Callout */}
              <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/35">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] uppercase tracking-wider text-amber-300 font-semibold">
                    Origin (Patient Zero)
                  </span>
                  <span className="text-[11px] font-mono text-emerald-300">
                    {analysis.prunedBenignEdgesCount} normal logs filtered out
                  </span>
                </div>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <span className="font-mono text-base font-bold text-white">{topCandidate.patientZero}</span>
                  <span className="text-xs font-mono text-amber-300">
                    {(topCandidate.confidence * 100).toFixed(0)}% Match
                  </span>
                </div>
              </div>

              {/* Clean Chronological Steps */}
              <div className="space-y-2">
                {topCandidate.causalChain.map((hop) => (
                  <div
                    key={hop.edgeId}
                    className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/90 text-[11px] space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-cyan-300">
                        {hop.stepNumber}. {hop.mitreTactic.replace(/^TA\d+\s+/, '')}
                      </span>
                      <span className={`px-1.5 py-0.5 rounded font-mono text-[10px] ${severityBadgeClass(hop.severity)}`}>
                        Risk {(hop.anomalyScore * 100).toFixed(0)}%
                      </span>
                    </div>
                    <div className="font-mono text-slate-200 break-all">
                      {hop.source} → <span className="text-rose-300">{hop.relationship}</span> → {hop.target}
                    </div>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <p className="text-xs text-slate-400">{analysis.copilotBriefing.executiveSummary}</p>
          )}

          {/* Concise AI Copilot Box */}
          <div className="p-3 rounded-xl bg-indigo-950/25 border border-indigo-500/30 space-y-1.5">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-indigo-300">
              <Bot className="w-4 h-4" />
              <span>AI Summary &amp; Next Steps</span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">{analysis.copilotBriefing.executiveSummary}</p>
            {analysis.copilotBriefing.recommendedActions.length > 0 && (
              <p className="text-[11px] text-slate-400 pt-1">
                <strong className="text-slate-200">Action:</strong> {analysis.copilotBriefing.recommendedActions[0]}
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
