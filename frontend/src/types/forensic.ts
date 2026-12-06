export interface GraphNodeDto {
  id: string;
  name: string;
  entityType: 'EXTERNAL_IP' | 'INTERNAL_HOST' | 'PROCESS' | 'FILE' | 'USER' | 'REGISTRY' | 'ENTITY' | string;
  inDegree: number;
  outDegree: number;
  maxAnomalyScore: number;
  attackInvolved: boolean;
  firstSeen: string;
  lastSeen: string;
}

export interface GraphEdgeDto {
  id: string;
  source: string;
  target: string;
  relationship: string;
  timestamp: string;
  eventHash: string;
  leafIndex: number;
  anomalyScore: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NORMAL' | string;
  mitreTactic: string;
  mitreTechnique: string;
  sourceFormat: string;
  isAttack: boolean;
  metadata: Record<string, unknown>;
}

export interface GraphSnapshotDto {
  nodes: GraphNodeDto[];
  edges: GraphEdgeDto[];
  totalEvents: number;
  totalEntities: number;
  anomalousEvents: number;
  merkleRoot: string | null;
  merkleVerified: boolean;
  neo4jConnected: boolean;
}

export interface GraphStatsDto {
  totalEvents: number;
  totalEntities: number;
  anomalousEvents: number;
  normalEvents: number;
  criticalEvents: number;
  merkleRoot: string | null;
  merkleVerified: boolean;
  neo4jConnected: boolean;
  bySource: Record<string, number>;
  bySeverity: Record<string, number>;
  byMitreTactic: Record<string, number>;
}

export interface CausalHopDto {
  stepNumber: number;
  edgeId: string;
  source: string;
  relationship: string;
  target: string;
  timestamp: string;
  anomalyScore: number;
  severity: string;
  mitreTactic: string;
  mitreTechnique: string;
  eventHash: string;
  deltaFromPreviousSeconds: number;
}

export interface RootCauseCandidateDto {
  rank: number;
  patientZero: string;
  patientZeroType: string;
  targetNode: string;
  confidence: number;
  avgAnomalyScore: number;
  maxAnomalyScore: number;
  hopCount: number;
  entryTimestamp: string;
  targetTimestamp: string;
  mitreStages: string[];
  causalChain: CausalHopDto[];
}

export interface CopilotBriefingDto {
  title: string;
  severity: string;
  executiveSummary: string;
  attackNarrative: string;
  mitreTactics: string[];
  recommendedActions: string[];
}

export interface IncidentAnalysisResponse {
  targetNode: string;
  deltaSeconds: number;
  threshold: number;
  temporalConstraintsVerified: boolean;
  prunedBenignEdgesCount: number;
  rankedRootCauses: RootCauseCandidateDto[];
  copilotBriefing: CopilotBriefingDto;
}

export interface IncidentSummaryDto {
  targetNode: string;
  topPatientZero: string;
  confidence: number;
  maxAnomalyScore: number;
  hopCount: number;
  severity: string;
  primaryMitreTactic: string;
  detectedAt: string;
}

export interface MerkleEntryDto {
  index: number;
  timestamp: string;
  subject: string;
  relationship: string;
  object: string;
  leafHash: string;
  recomputedHash: string;
  valid: boolean;
  canonicalJson: string;
}

export interface MerkleStatusResponseDto {
  anchoredRoot: string | null;
  currentComputedRoot: string | null;
  totalLeaves: number;
  integrityValid: boolean;
  tamperedLeafIndex: number | null;
  statusMessage: string;
  recentEntries: MerkleEntryDto[];
}

export interface MerkleProofResponseDto {
  leafIndex: number;
  leafHash: string;
  anchoredRoot: string;
  recomputedRoot: string;
  verified: boolean;
  auditPath: Array<{ siblingHash: string; position: 'LEFT' | 'RIGHT' }>;
}

export interface ModelMetricBlock {
  precision: number;
  recall: number;
  f1Score: number;
  accuracy: number;
  falsePositiveRate: number;
  rocAuc: number;
  confusionMatrix: { tn: number; fp: number; fn: number; tp: number };
}

export interface MlMetricsDto {
  modelName: string;
  trainedAt: string;
  dataset: {
    name: string;
    trainTotalRows: number;
    trainNormalBaselineRows: number;
    testRows: number;
    testAttackRows: number;
    testNormalRows: number;
  };
  hyperparameters: {
    n_estimators: number;
    max_samples: number;
    contamination: number;
    max_features: number;
    decisionThreshold: number;
  };
  isolationForest: ModelMetricBlock;
  ruleBasedSiem: ModelMetricBlock;
  categoryBreakdown: Array<{
    category: string;
    count: number;
    avgScore: number;
    detectionRate: number;
    isAttack: boolean;
  }>;
  rocCurve: Array<{ fpr: number; tpr: number }>;
  scoreHistogram: Array<{ bucket: string; normalCount: number; attackCount: number }>;
}

export interface IngestionResponse {
  normalizedEvent: {
    timestamp: string;
    subject: string;
    relationship: string;
    object: string;
    metadata: Record<string, unknown>;
  };
  eventHash: string;
  merkleRoot: string;
  leafIndex: number;
  anomalyScore: number;
  severity: string;
  mitreTactic: string;
  mitreTechnique: string;
  scoringEngine: string;
  neo4jPersisted: boolean;
}

export interface HealthStatusDto {
  backend: string;
  neo4jConnected: boolean;
  mlServiceConnected: boolean;
  totalEventsInGraph: number;
}
