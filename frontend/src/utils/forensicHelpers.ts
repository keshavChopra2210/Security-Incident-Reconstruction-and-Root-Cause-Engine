import { GraphEdgeDto, IncidentAnalysisResponse } from '../types/forensic';

export function shortHash(hash?: string | null, len = 14): string {
  if (!hash) return 'N/A';
  return hash.length <= len ? hash : `${hash.slice(0, len)}...`;
}

export function formatUtcTime(iso?: string): string {
  if (!iso) return 'N/A';
  try {
    return new Date(iso).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  } catch {
    return iso;
  }
}

export function severityBadgeClass(severity?: string): string {
  switch ((severity || '').toUpperCase()) {
    case 'CRITICAL':
      return 'bg-rose-500/15 text-rose-400 border border-rose-500/40';
    case 'HIGH':
      return 'bg-amber-500/15 text-amber-300 border border-amber-500/40';
    case 'MEDIUM':
      return 'bg-yellow-500/15 text-yellow-300 border border-yellow-500/40';
    case 'LOW':
      return 'bg-sky-500/15 text-sky-300 border border-sky-500/40';
    default:
      return 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/40';
  }
}

export function sliceEdgesChronologically(edges: GraphEdgeDto[], limitCount: number): GraphEdgeDto[] {
  const sorted = [...edges].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  return sorted.slice(0, Math.max(0, Math.min(limitCount, sorted.length)));
}

export function exportForensicReportHtml(analysis: IncidentAnalysisResponse, merkleRoot: string | null): void {
  const top = analysis.rankedRootCauses[0];
  const html = `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Forensic Incident Report — ${analysis.targetNode}</title>
  <style>
    body { font-family: Arial, sans-serif; max-width: 900px; margin: 36px auto; color: #1e293b; line-height: 1.5; }
    h1, h2 { color: #0f172a; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; }
    .meta { background: #f8fafc; padding: 14px; border: 1px solid #cbd5e1; border-radius: 6px; font-family: monospace; font-size: 13px; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
    th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; }
    th { background: #f1f5f9; }
    .badge { padding: 2px 8px; border-radius: 4px; background: #fee2e2; color: #991b1b; font-weight: bold; }
  </style>
</head>
<body>
  <h1>Forensic Incident Reconstruction Report</h1>
  <div class="meta">
    <strong>System:</strong> AI-Assisted Security Incident & Root Cause Analysis Engine (UPES)<br/>
    <strong>Target Alert Node:</strong> ${analysis.targetNode}<br/>
    <strong>Identified Patient Zero:</strong> ${top ? top.patientZero : 'None'}<br/>
    <strong>Confidence:</strong> ${top ? (top.confidence * 100).toFixed(1) + '%' : 'N/A'} |
    <strong>Temporal Window (&Delta;t):</strong> ${analysis.deltaSeconds}s |
    <strong>Threshold (&tau;):</strong> ${analysis.threshold}<br/>
    <strong>Anchored SHA-256 Merkle Root:</strong> ${merkleRoot || 'N/A'}<br/>
    <strong>Generated:</strong> ${new Date().toISOString()}
  </div>
  <h2>AI Forensic Copilot Briefing</h2>
  <p><span class="badge">${analysis.copilotBriefing.severity}</span> <strong>${analysis.copilotBriefing.title}</strong></p>
  <p>${analysis.copilotBriefing.executiveSummary}</p>
  <pre style="white-space:pre-wrap;background:#f8fafc;padding:12px;border:1px solid #e2e8f0;">${analysis.copilotBriefing.attackNarrative}</pre>
  <h2>Reconstructed Causal Intrusion Chain</h2>
  <table>
    <thead>
      <tr><th>Step</th><th>Timestamp</th><th>Source</th><th>Action</th><th>Target</th><th>ML Score</th><th>MITRE ATT&CK</th><th>Leaf Hash</th></tr>
    </thead>
    <tbody>
      ${(top?.causalChain ?? [])
        .map(
          (h) => `<tr>
          <td>${h.stepNumber}</td>
          <td>${h.timestamp}</td>
          <td>${h.source}</td>
          <td>${h.relationship}</td>
          <td>${h.target}</td>
          <td>${h.anomalyScore.toFixed(2)}</td>
          <td>${h.mitreTactic} (${h.mitreTechnique})</td>
          <td style="font-family:monospace">${h.eventHash.slice(0, 14)}...</td>
        </tr>`
        )
        .join('')}
    </tbody>
  </table>
  <h2>Recommended Containment Actions</h2>
  <ul>${analysis.copilotBriefing.recommendedActions.map((a) => `<li>${a}</li>`).join('')}</ul>
</body>
</html>`;

  const blob = new Blob([html], { type: 'text/html' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `forensic-report-${analysis.targetNode.replace(/[^a-zA-Z0-9._-]/g, '_')}.html`;
  a.click();
  URL.revokeObjectURL(url);
}
