import { useCallback, useEffect, useState } from 'react';
import { KpiStrip } from './components/KpiStrip';
import { ActiveTab, TopNavHeader } from './components/TopNavHeader';
import { CytoscapeGraphCanvas } from './components/CytoscapeGraphCanvas';
import { InspectorAndRootCausePanel } from './components/InspectorAndRootCausePanel';
import { MlAnalyticsView } from './components/MlAnalyticsView';
import { MerkleVerifierView } from './components/MerkleVerifierView';
import { LogIngestionConsoleView } from './components/LogIngestionConsoleView';
import { forensicApi } from './services/api';
import {
  buildDemoMerkleStatus,
  buildDemoRootCauseAnalysis,
  buildDemoStats,
  buildSnapshotFromEdges,
  DEMO_EDGES,
  DEMO_INCIDENTS,
  REAL_UNSW_ML_METRICS,
} from './data/demoFallbackData';
import {
  GraphEdgeDto,
  GraphNodeDto,
  GraphSnapshotDto,
  GraphStatsDto,
  HealthStatusDto,
  IncidentAnalysisResponse,
  IncidentSummaryDto,
  IngestionResponse,
  MerkleProofResponseDto,
  MerkleStatusResponseDto,
  MlMetricsDto,
} from './types/forensic';

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('graph');
  const [demoMode, setDemoMode] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);

  const [health, setHealth] = useState<HealthStatusDto | null>(null);
  const [snapshot, setSnapshot] = useState<GraphSnapshotDto>(() => buildSnapshotFromEdges(DEMO_EDGES));
  const [stats, setStats] = useState<GraphStatsDto>(() => buildDemoStats());
  const [incidents, setIncidents] = useState<IncidentSummaryDto[]>(DEMO_INCIDENTS);
  const [selectedTarget, setSelectedTarget] = useState<string>('198.51.100.77');
  const [analysis, setAnalysis] = useState<IncidentAnalysisResponse>(() =>
    buildDemoRootCauseAnalysis('198.51.100.77')
  );
  const [mlMetrics, setMlMetrics] = useState<MlMetricsDto>(REAL_UNSW_ML_METRICS);
  const [merkleStatus, setMerkleStatus] = useState<MerkleStatusResponseDto>(() => buildDemoMerkleStatus(false));
  const [merkleProof, setMerkleProof] = useState<MerkleProofResponseDto | null>(null);

  const [selectedNode, setSelectedNode] = useState<GraphNodeDto | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdgeDto | null>(null);

  const loadLiveState = useCallback(async (preferredTarget?: string) => {
    setLoading(true);
    try {
      const h = await forensicApi.getHealth();
      setHealth(h);
      setDemoMode(false);

      // Load real evaluation metrics if available
      forensicApi
        .getMlMetrics()
        .then(setMlMetrics)
        .catch(() => setMlMetrics(REAL_UNSW_ML_METRICS));

      // If live graph is empty on first boot, auto-seed multi-stage APT + UNSW demo scenario
      if (h.totalEventsInGraph === 0) {
        await forensicApi.replayAptScenario(false);
      }

      const [g, st, inc, mk] = await Promise.all([
        forensicApi.getGraph(),
        forensicApi.getStats(),
        forensicApi.getIncidents(),
        forensicApi.getMerkleStatus(),
      ]);

      setSnapshot(g);
      setStats(st);
      setIncidents(inc);
      setMerkleStatus(mk);

      const nextTarget = preferredTarget || inc[0]?.targetNode || '';
      if (nextTarget) {
        setSelectedTarget(nextTarget);
        const rc = await forensicApi.traceRootCause(nextTarget);
        setAnalysis(rc);
      }
      setBannerMsg(null);
    } catch {
      // Seamless fallback to offline demo data if Spring Boot isn't running
      setDemoMode(true);
      setHealth(null);
      setSnapshot(buildSnapshotFromEdges(DEMO_EDGES));
      setStats(buildDemoStats());
      setIncidents(DEMO_INCIDENTS);
      setSelectedTarget('198.51.100.77');
      setAnalysis(buildDemoRootCauseAnalysis('198.51.100.77'));
      setMerkleStatus(buildDemoMerkleStatus(false));
      setBannerMsg('Live API unreachable — running in interactive Offline Demo Mode with verified UNSW-NB15 & APT telemetry.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadLiveState();
  }, [loadLiveState]);

  const handleSelectTarget = async (targetNode: string) => {
    setSelectedTarget(targetNode);
    if (demoMode) {
      setAnalysis(buildDemoRootCauseAnalysis(targetNode));
      return;
    }
    try {
      const rc = await forensicApi.traceRootCause(targetNode);
      setAnalysis(rc);
    } catch {
      setAnalysis(buildDemoRootCauseAnalysis(targetNode));
    }
  };

  const handleReplayApt = async () => {
    if (demoMode) {
      setSnapshot(buildSnapshotFromEdges(DEMO_EDGES));
      setStats(buildDemoStats());
      setIncidents(DEMO_INCIDENTS);
      setSelectedTarget('198.51.100.77');
      setAnalysis(buildDemoRootCauseAnalysis('198.51.100.77'));
      setMerkleStatus(buildDemoMerkleStatus(false));
      setBannerMsg('Replayed multi-stage APT + UNSW-NB15 dataset in Demo Mode.');
      return;
    }
    setLoading(true);
    try {
      const res = await forensicApi.replayAptScenario(true);
      await loadLiveState(res.recommendedTarget);
      setBannerMsg(`Ingested ${res.ingestedCount} multi-source events to Neo4j & Merkle Ledger.`);
    } finally {
      setLoading(false);
    }
  };

  const handleReplayUnsw = async () => {
    if (demoMode) {
      setBannerMsg('Switch to Live Backend Mode (with Spring Boot running on :8080) to stream UNSW-NB15_1.csv.');
      return;
    }
    setLoading(true);
    try {
      const res = await forensicApi.replayUnswCsv(35, false);
      await loadLiveState();
      setBannerMsg(`Streamed ${res.ingestedCount} real UNSW-NB15_1.csv network flows through Isolation Forest & Neo4j.`);
    } finally {
      setLoading(false);
    }
  };

  const handleClearGraph = async () => {
    if (demoMode) {
      setSnapshot(buildSnapshotFromEdges([], undefined, true));
      setStats({
        totalEvents: 0,
        totalEntities: 0,
        anomalousEvents: 0,
        normalEvents: 0,
        criticalEvents: 0,
        merkleRoot: null,
        merkleVerified: true,
        neo4jConnected: false,
        bySource: {},
        bySeverity: {},
        byMitreTactic: {},
      });
      setIncidents([]);
      return;
    }
    setLoading(true);
    try {
      await forensicApi.clearGraph(true);
      setSnapshot(buildSnapshotFromEdges([], undefined, true));
      setIncidents([]);
      setMerkleStatus(await forensicApi.getMerkleStatus());
      setStats(await forensicApi.getStats());
      setSelectedNode(null);
      setSelectedEdge(null);
    } finally {
      setLoading(false);
    }
  };

  const handleRescoreGraph = async () => {
    if (demoMode) {
      setBannerMsg('Demo graph already scored with Scikit-Learn Isolation Forest weights.');
      return;
    }
    setLoading(true);
    try {
      const res = await forensicApi.rescoreGraph();
      await loadLiveState(selectedTarget);
      setBannerMsg(`Re-scored ${res.edgesUpdated} graph edges via Python Isolation Forest service.`);
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyMerkle = async () => {
    if (demoMode) {
      setMerkleStatus((prev) => buildDemoMerkleStatus(!prev.integrityValid ? true : false));
      return;
    }
    const status = await forensicApi.getMerkleStatus();
    setMerkleStatus(status);
  };

  const handleSimulateTamper = async (leafIndex?: number) => {
    if (demoMode) {
      const tampered = buildDemoMerkleStatus(true);
      setMerkleStatus(tampered);
      setStats((s) => ({ ...s, merkleVerified: false }));
      return;
    }
    const tampered = await forensicApi.simulateTamper(leafIndex, 'TAMPERED_BENIGN_PROCESS');
    setMerkleStatus(tampered);
    setStats((s) => ({ ...s, merkleVerified: tampered.integrityValid }));
  };

  const handleRestoreMerkle = async () => {
    if (demoMode) {
      const restored = buildDemoMerkleStatus(false);
      setMerkleStatus(restored);
      setStats((s) => ({ ...s, merkleVerified: true }));
      return;
    }
    const restored = await forensicApi.restoreMerkle();
    setMerkleStatus(restored);
    setStats((s) => ({ ...s, merkleVerified: restored.integrityValid }));
  };

  const handleInspectProof = async (leafIndex: number) => {
    if (demoMode) {
      const entry = DEMO_EDGES.find((e) => e.leafIndex === leafIndex) || DEMO_EDGES[0];
      setMerkleProof({
        leafIndex,
        leafHash: entry.eventHash,
        anchoredRoot: merkleStatus.anchoredRoot || '',
        recomputedRoot: merkleStatus.currentComputedRoot || '',
        verified: merkleStatus.integrityValid,
        auditPath: [
          { siblingHash: '27f51623d4d618ab3cc4b6bb91d015b8c804fc320c3b6593fa1c047cb7a9e010', position: 'RIGHT' },
          { siblingHash: '4832d713ab77c09f34a1a1d5cb3e12f9b11ab30e66c8e992a00fe3e3b4c512ab', position: 'LEFT' },
          { siblingHash: 'f5ff55e0b6416c8d5aa17093912b51ff981094bb01cd782fa0b23805ce1f6593', position: 'RIGHT' },
        ],
      });
      return;
    }
    const pr = await forensicApi.getMerkleProof(leafIndex);
    setMerkleProof(pr);
  };

  const handleIngest = async (source: string, rawLog: string): Promise<IngestionResponse[]> => {
    if (demoMode) {
      throw new Error('Switch to Live Backend Mode (Spring Boot on port 8080) to ingest new custom logs.');
    }
    const lineFormats = ['CUSTOM', 'DARPA_98', 'UNSW_NB15', 'AUDITD'];
    const lines = lineFormats.includes(source)
      ? rawLog
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean)
      : [rawLog.trim()];

    const responses =
      lines.length > 1
        ? await forensicApi.ingestBatch(lines.map((line) => ({ source, rawLog: line })))
        : [await forensicApi.ingestLog(source, lines[0])];

    const last = responses[responses.length - 1];
    await loadLiveState(last?.normalizedEvent?.object);
    return responses;
  };

  return (
    <div className="min-h-screen flex flex-col bg-slate-950 text-slate-100">
      <TopNavHeader
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        demoMode={demoMode}
        setDemoMode={(val) => {
          if (!val) {
            void loadLiveState();
          } else {
            setDemoMode(true);
          }
        }}
        health={health}
        merkleRoot={merkleStatus.anchoredRoot}
        merkleVerified={merkleStatus.integrityValid}
        loading={loading}
        onReplayApt={() => void handleReplayApt()}
        onReplayUnsw={() => void handleReplayUnsw()}
        onClearGraph={() => void handleClearGraph()}
        onRefresh={() => void loadLiveState(selectedTarget)}
      />

      <main className="flex-1 max-w-[1600px] w-full mx-auto px-4 py-4 space-y-4">
        {bannerMsg && (
          <div className="rounded-lg bg-cyan-950/40 border border-cyan-500/35 px-3.5 py-2 text-xs text-cyan-200 flex items-center justify-between">
            <span>{bannerMsg}</span>
            <button onClick={() => setBannerMsg(null)} className="text-cyan-400 hover:underline ml-4 cursor-pointer">
              Dismiss
            </button>
          </div>
        )}

        <KpiStrip stats={stats} incidents={incidents} />

        {activeTab === 'graph' && (
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <div className="xl:col-span-8">
              <CytoscapeGraphCanvas
                nodes={snapshot.nodes}
                edges={snapshot.edges}
                activeAnalysis={analysis}
                selectedNode={selectedNode}
                selectedEdge={selectedEdge}
                onSelectNode={setSelectedNode}
                onSelectEdge={setSelectedEdge}
              />
            </div>
            <div className="xl:col-span-4">
              <InspectorAndRootCausePanel
                incidents={incidents}
                selectedTarget={selectedTarget}
                onSelectTarget={(t) => void handleSelectTarget(t)}
                analysis={analysis}
                selectedNode={selectedNode}
                selectedEdge={selectedEdge}
                merkleRoot={merkleStatus.anchoredRoot}
              />
            </div>
          </div>
        )}

        {activeTab === 'ml' && (
          <MlAnalyticsView
            metrics={mlMetrics}
            edges={snapshot.edges}
            onRescoreGraph={() => void handleRescoreGraph()}
            loading={loading}
          />
        )}

        {activeTab === 'merkle' && (
          <MerkleVerifierView
            status={merkleStatus}
            proof={merkleProof}
            onVerify={() => void handleVerifyMerkle()}
            onSimulateTamper={(idx) => void handleSimulateTamper(idx)}
            onRestore={() => void handleRestoreMerkle()}
            onInspectProof={(idx) => void handleInspectProof(idx)}
          />
        )}

        {activeTab === 'ingest' && (
          <LogIngestionConsoleView onIngest={handleIngest} loading={loading} />
        )}
      </main>

      <footer className="border-t border-slate-900 bg-slate-950 py-3 px-4 text-[11px] text-slate-500">
        <div className="max-w-[1600px] mx-auto flex flex-wrap items-center justify-between gap-2">
          <span>
            AI-Assisted Security Incident Reconstruction &amp; Root Cause Analysis Engine · School of Computer Science,
            UPES Dehradun
          </span>
          <span className="font-mono">
            Team: Siya Chauhan · Vishesh Kumar Duggal · Mudit Singh Bora · Keshav Chopra | Mentor: Prof. N. Prasanthi Kumari
          </span>
        </div>
      </footer>
    </div>
  );
}

export default App;
