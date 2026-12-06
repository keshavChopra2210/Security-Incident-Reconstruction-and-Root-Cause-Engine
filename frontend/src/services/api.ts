import {
  GraphSnapshotDto,
  GraphStatsDto,
  HealthStatusDto,
  IncidentAnalysisResponse,
  IncidentSummaryDto,
  IngestionResponse,
  MerkleProofResponseDto,
  MerkleStatusResponseDto,
  MlMetricsDto,
} from '../types/forensic';

const API_BASE = 'http://127.0.0.1:8080/api/v1';

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal });
    if (!res.ok) {
      const txt = await res.text();
      throw new Error(`HTTP ${res.status}: ${txt}`);
    }
    return (await res.json()) as T;
  } finally {
    clearTimeout(timeout);
  }
}

export const forensicApi = {
  getHealth: () => fetchJson<HealthStatusDto>(`${API_BASE}/health`),

  getGraph: (minScore = 0.0, attackOnly = false, source = 'ALL') =>
    fetchJson<GraphSnapshotDto>(
      `${API_BASE}/graph?minScore=${minScore}&attackOnly=${attackOnly}&source=${encodeURIComponent(source)}`
    ),

  getStats: () => fetchJson<GraphStatsDto>(`${API_BASE}/graph/stats`),

  clearGraph: (includeNeo4j = true) =>
    fetchJson<{ status: string }>(`${API_BASE}/graph?includeNeo4j=${includeNeo4j}`, { method: 'DELETE' }),

  ingestLog: (source: string, rawLog: string) =>
    fetchJson<IngestionResponse>(`${API_BASE}/logs/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source, rawLog }),
    }),

  ingestBatch: (items: Array<{ source: string; rawLog: string }>) =>
    fetchJson<IngestionResponse[]>(`${API_BASE}/logs/ingest/batch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(items),
    }),

  replayAptScenario: (reset = true) =>
    fetchJson<{ scenario: string; ingestedCount: number; merkleRoot: string; recommendedTarget: string }>(
      `${API_BASE}/demo/replay-apt?reset=${reset}`,
      { method: 'POST' }
    ),

  replayUnswCsv: (limit = 35, reset = false) =>
    fetchJson<{ scenario: string; ingestedCount: number; merkleRoot: string }>(
      `${API_BASE}/demo/replay-unsw?limit=${limit}&reset=${reset}`,
      { method: 'POST' }
    ),

  getIncidents: (threshold = 0.55, deltaSeconds = 172800) =>
    fetchJson<IncidentSummaryDto[]>(
      `${API_BASE}/analysis/incidents?threshold=${threshold}&deltaSeconds=${deltaSeconds}`
    ),

  traceRootCause: (targetNode: string, threshold = 0.55, deltaSeconds = 172800) =>
    fetchJson<IncidentAnalysisResponse>(
      `${API_BASE}/analysis/root-cause?targetNode=${encodeURIComponent(targetNode)}&threshold=${threshold}&deltaSeconds=${deltaSeconds}`
    ),

  rescoreGraph: () =>
    fetchJson<{ status: string; edgesUpdated: number }>(`${API_BASE}/analysis/rescore`, { method: 'POST' }),

  getMlMetrics: () => fetchJson<MlMetricsDto>(`${API_BASE}/analysis/ml-metrics`),

  getMerkleStatus: () => fetchJson<MerkleStatusResponseDto>(`${API_BASE}/merkle/status`),

  getMerkleProof: (leafIndex: number) => fetchJson<MerkleProofResponseDto>(`${API_BASE}/merkle/proof/${leafIndex}`),

  simulateTamper: (leafIndex?: number, tamperedSubject?: string) =>
    fetchJson<MerkleStatusResponseDto>(`${API_BASE}/merkle/simulate-tamper`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ leafIndex, tamperedSubject }),
    }),

  restoreMerkle: () => fetchJson<MerkleStatusResponseDto>(`${API_BASE}/merkle/restore`, { method: 'POST' }),
};
