import {
  GraphEdgeDto,
  GraphNodeDto,
  GraphSnapshotDto,
  GraphStatsDto,
  IncidentAnalysisResponse,
  IncidentSummaryDto,
  MerkleStatusResponseDto,
  MlMetricsDto,
} from '../types/forensic';

export const REAL_UNSW_ML_METRICS: MlMetricsDto = {
  modelName: 'Unsupervised Isolation Forest (Scikit-Learn)',
  trainedAt: '2026-12-06T21:09:24Z',
  dataset: {
    name: 'UNSW-NB15',
    trainTotalRows: 175341,
    trainNormalBaselineRows: 56000,
    testRows: 82332,
    testAttackRows: 45332,
    testNormalRows: 37000,
  },
  hyperparameters: {
    n_estimators: 200,
    max_samples: 512,
    contamination: 0.08,
    max_features: 0.85,
    decisionThreshold: 0.0169,
  },
  isolationForest: {
    precision: 0.8399,
    recall: 0.684,
    f1Score: 0.754,
    accuracy: 0.7543,
    falsePositiveRate: 0.1597,
    confusionMatrix: { tn: 31090, fp: 5910, fn: 14323, tp: 31009 },
    rocAuc: 0.8533,
  },
  ruleBasedSiem: {
    precision: 0.6105,
    recall: 0.5696,
    f1Score: 0.5894,
    accuracy: 0.563,
    falsePositiveRate: 0.4452,
    confusionMatrix: { tn: 20527, fp: 16473, fn: 19509, tp: 25823 },
    rocAuc: 0.5622,
  },
  categoryBreakdown: [
    { category: 'Normal', count: 37000, avgScore: 0.2979, detectionRate: 0.1597, isAttack: false },
    { category: 'Generic', count: 18871, avgScore: 0.7776, detectionRate: 0.9784, isAttack: true },
    { category: 'Exploits', count: 11132, avgScore: 0.4993, detectionRate: 0.4725, isAttack: true },
    { category: 'Fuzzers', count: 6062, avgScore: 0.4143, detectionRate: 0.3814, isAttack: true },
    { category: 'DoS', count: 4089, avgScore: 0.5856, detectionRate: 0.7748, isAttack: true },
    { category: 'Reconnaissance', count: 3496, avgScore: 0.3625, detectionRate: 0.1596, isAttack: true },
    { category: 'Analysis', count: 677, avgScore: 0.6408, detectionRate: 0.9143, isAttack: true },
    { category: 'Backdoor', count: 583, avgScore: 0.6529, detectionRate: 0.9039, isAttack: true },
    { category: 'Shellcode', count: 378, avgScore: 0.3441, detectionRate: 0.2381, isAttack: true },
    { category: 'Worms', count: 44, avgScore: 0.415, detectionRate: 0.25, isAttack: true },
  ],
  rocCurve: [
    { fpr: 0.0, tpr: 0.0 },
    { fpr: 0.0189, tpr: 0.2541 },
    { fpr: 0.0445, tpr: 0.4034 },
    { fpr: 0.0766, tpr: 0.5414 },
    { fpr: 0.1305, tpr: 0.6366 },
    { fpr: 0.1685, tpr: 0.694 },
    { fpr: 0.2078, tpr: 0.7451 },
    { fpr: 0.2542, tpr: 0.7762 },
    { fpr: 0.2945, tpr: 0.8149 },
    { fpr: 0.3431, tpr: 0.8537 },
    { fpr: 0.3899, tpr: 0.8898 },
    { fpr: 0.4605, tpr: 0.9124 },
    { fpr: 0.5287, tpr: 0.9365 },
    { fpr: 0.6037, tpr: 0.9613 },
    { fpr: 0.7141, tpr: 0.9905 },
    { fpr: 1.0, tpr: 1.0 },
  ],
  scoreHistogram: [
    { bucket: '0.0-0.1', normalCount: 0, attackCount: 0 },
    { bucket: '0.1-0.2', normalCount: 16629, attackCount: 2552 },
    { bucket: '0.2-0.3', normalCount: 6997, attackCount: 3224 },
    { bucket: '0.3-0.4', normalCount: 3082, attackCount: 3398 },
    { bucket: '0.4-0.5', normalCount: 4382, attackCount: 5149 },
    { bucket: '0.5-0.6', normalCount: 2517, attackCount: 4116 },
    { bucket: '0.6-0.7', normalCount: 2153, attackCount: 11091 },
    { bucket: '0.7-0.8', normalCount: 618, attackCount: 4930 },
    { bucket: '0.8-0.9', normalCount: 443, attackCount: 7017 },
    { bucket: '0.9-1.0', normalCount: 179, attackCount: 3855 },
  ],
};

const T0 = Date.now() - 45 * 60 * 1000;
const ts = (offsetSec: number) => new Date(T0 + offsetSec * 1000).toISOString();

export const DEMO_EDGES: GraphEdgeDto[] = [
  {
    id: 'demo-1',
    source: '59.166.0.0',
    target: '149.171.126.6',
    relationship: 'NORMAL_UDP',
    timestamp: ts(10),
    eventHash: '03667fb39993a8492e15a7c0913d7c66f1aa45b8f9191b423df7e09f024d19c1',
    leafIndex: 0,
    anomalyScore: 0.14,
    severity: 'NORMAL',
    mitreTactic: 'Benign Baseline',
    mitreTechnique: 'Normal Telemetry',
    sourceFormat: 'UNSW_NB15',
    isAttack: false,
    metadata: { proto: 'udp', sport: '1390', dport: '53', state: 'CON', sbytes: 132 },
  },
  {
    id: 'demo-2',
    source: '59.166.0.5',
    target: '149.171.126.5',
    relationship: 'NORMAL_UDP',
    timestamp: ts(25),
    eventHash: '27f51623d4d618ab3cc4b6bb91d015b8c804fc320c3b6593fa1c047cb7a9e010',
    leafIndex: 1,
    anomalyScore: 0.18,
    severity: 'NORMAL',
    mitreTactic: 'Benign Baseline',
    mitreTechnique: 'Normal Telemetry',
    sourceFormat: 'UNSW_NB15',
    isAttack: false,
    metadata: { proto: 'udp', sport: '3593', dport: '53', state: 'CON', sbytes: 146 },
  },
  {
    id: 'demo-3',
    source: 'explorer.exe',
    target: 'chrome.exe',
    relationship: 'EXECUTED',
    timestamp: ts(45),
    eventHash: '4832d713ab77c09f34a1a1d5cb3e12f9b11ab30e66c8e992a00fe3e3b4c512ab',
    leafIndex: 2,
    anomalyScore: 0.19,
    severity: 'NORMAL',
    mitreTactic: 'Benign Baseline',
    mitreTechnique: 'Normal Telemetry',
    sourceFormat: 'SYSMON',
    isAttack: false,
    metadata: { eventId: 1, pid: '2204' },
  },
  {
    id: 'demo-4',
    source: '185.220.101.4',
    target: '10.40.182.15',
    relationship: 'ATTACK_EXPLOITS',
    timestamp: ts(120),
    eventHash: '89af3be37dfff37e19c5308a1aa0cb99a7bd6b18fe2cb616e1fc3f6f89f9b201',
    leafIndex: 3,
    anomalyScore: 0.91,
    severity: 'CRITICAL',
    mitreTactic: 'TA0001 Initial Access',
    mitreTechnique: 'T1190 Exploit Public-Facing Application',
    sourceFormat: 'UNSW_NB15',
    isAttack: true,
    metadata: { proto: 'tcp', dport: '443', sbytes: 18400, attack_cat: 'Exploits' },
  },
  {
    id: 'demo-5',
    source: '10.40.182.15',
    target: 'outlook.exe',
    relationship: 'EXECUTED',
    timestamp: ts(180),
    eventHash: 'a68ec268b7107fa13b4e11f21d6d43cc6821c078772da48be0c5924cb4002f32',
    leafIndex: 4,
    anomalyScore: 0.72,
    severity: 'HIGH',
    mitreTactic: 'TA0002 Execution',
    mitreTechnique: 'T1059 Command and Scripting Interpreter',
    sourceFormat: 'SYSMON',
    isAttack: true,
    metadata: { eventId: 1, pid: '4112' },
  },
  {
    id: 'demo-6',
    source: 'outlook.exe',
    target: 'powershell.exe',
    relationship: 'EXECUTED',
    timestamp: ts(240),
    eventHash: 'c5811debd54261a7e8d8734cf6e7b3e62f3b9aa0be530a0a7bb7189e923ad799',
    leafIndex: 5,
    anomalyScore: 0.89,
    severity: 'CRITICAL',
    mitreTactic: 'TA0002 Execution',
    mitreTechnique: 'T1059 Command and Scripting Interpreter',
    sourceFormat: 'SYSMON',
    isAttack: true,
    metadata: { eventId: 1, pid: '5520', CommandLine: 'powershell.exe -EncodedCommand SQBFAFgA' },
  },
  {
    id: 'demo-7',
    source: 'powershell.exe',
    target: 'lsass.exe',
    relationship: 'INJECTED_INTO',
    timestamp: ts(320),
    eventHash: 'f5ff55e0b6416c8d5aa17093912b51ff981094bb01cd782fa0b23805ce1f6593',
    leafIndex: 6,
    anomalyScore: 0.95,
    severity: 'CRITICAL',
    mitreTactic: 'TA0006 Credential Access',
    mitreTechnique: 'T1003 OS Credential Dumping',
    sourceFormat: 'SYSMON',
    isAttack: true,
    metadata: { eventId: 10, GrantedAccess: '0x1010' },
  },
  {
    id: 'demo-8',
    source: 'lsass.exe',
    target: '149.171.126.16',
    relationship: 'CONNECTED_TO',
    timestamp: ts(420),
    eventHash: '19d32cb9fbdf8a1f34c91ec2f12894aa0b87f24c9e30f9e5aa6b1f81c290bc72',
    leafIndex: 7,
    anomalyScore: 0.88,
    severity: 'CRITICAL',
    mitreTactic: 'TA0008 Lateral Movement',
    mitreTechnique: 'T1021 Remote Services (SMB/SSH)',
    sourceFormat: 'SYSMON',
    isAttack: true,
    metadata: { eventId: 3, dport: '445', Protocol: 'tcp' },
  },
  {
    id: 'demo-9',
    source: '149.171.126.16',
    target: '/etc/shadow',
    relationship: 'ACCESSED',
    timestamp: ts(500),
    eventHash: 'd2c74ab443f26ba66cc2fe8704224f9c273bb6f8bc1dfaa398a0bc0f1a46a814',
    leafIndex: 8,
    anomalyScore: 0.92,
    severity: 'CRITICAL',
    mitreTactic: 'TA0006 Credential Access',
    mitreTechnique: 'T1003 OS Credential Dumping',
    sourceFormat: 'AUDITD',
    isAttack: true,
    metadata: { syscall: '257', uid: '0' },
  },
  {
    id: 'demo-10',
    source: '149.171.126.16',
    target: '/opt/db/customer_dump.zip',
    relationship: 'EVENT_WRITE',
    timestamp: ts(580),
    eventHash: '9179ce24084152291ac11eb6a9f0a7d9d8115f09cd706d887b4a07152fe4b9a8',
    leafIndex: 9,
    anomalyScore: 0.86,
    severity: 'CRITICAL',
    mitreTactic: 'TA0002 Execution',
    mitreTechnique: 'T1105 Ingress Tool Transfer',
    sourceFormat: 'THEIA',
    isAttack: true,
    metadata: { size_bytes: 84500000, cdm_version: 20 },
  },
  {
    id: 'demo-11',
    source: '/opt/db/customer_dump.zip',
    target: '198.51.100.77',
    relationship: 'CONNECTED_TO',
    timestamp: ts(660),
    eventHash: 'c262c910078bc2aa5ef9b024f181f29a8f1f8b3c0bc2a8bb88ff144cd664e9a1',
    leafIndex: 10,
    anomalyScore: 0.97,
    severity: 'CRITICAL',
    mitreTactic: 'TA0010 Exfiltration',
    mitreTechnique: 'T1041 Exfiltration Over C2 Channel',
    sourceFormat: 'SYSMON',
    isAttack: true,
    metadata: { eventId: 3, dport: '4444', Protocol: 'tcp' },
  },
  {
    id: 'demo-12',
    source: '175.45.176.3',
    target: '175.45.176.2',
    relationship: 'ATTACK_RECONNAISSANCE',
    timestamp: ts(720),
    eventHash: 'e9e995fd36fdab19b120e4d23c1b22ff4498a12cb9d8843f1c2e7c5a18b490c1',
    leafIndex: 11,
    anomalyScore: 0.85,
    severity: 'CRITICAL',
    mitreTactic: 'TA0043 Reconnaissance',
    mitreTechnique: 'T1595 Active Scanning',
    sourceFormat: 'UNSW_NB15',
    isAttack: true,
    metadata: { proto: 'tcp', dport: '8080', attack_cat: 'Reconnaissance' },
  },
  {
    id: 'demo-13',
    source: '175.45.176.2',
    target: '149.171.126.18',
    relationship: 'ATTACK_EXPLOITS',
    timestamp: ts(780),
    eventHash: '004804b978b27d39af5ee07d63b7a8c2f4cab1273aec88190d2a5c34be21e0f9',
    leafIndex: 12,
    anomalyScore: 0.90,
    severity: 'CRITICAL',
    mitreTactic: 'TA0001 Initial Access',
    mitreTechnique: 'T1190 Exploit Public-Facing Application',
    sourceFormat: 'UNSW_NB15',
    isAttack: true,
    metadata: { proto: 'tcp', dport: '80', attack_cat: 'Exploits' },
  },
];

export function classifyEntityType(name: string): string {
  const lower = name.toLowerCase();
  if (/^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(name)) {
    if (
      lower.startsWith('10.') ||
      lower.startsWith('192.168.') ||
      lower.startsWith('149.171.') ||
      lower.startsWith('59.166.')
    ) {
      return 'INTERNAL_HOST';
    }
    return 'EXTERNAL_IP';
  }
  if (lower.endsWith('.exe') || lower.includes('powershell')) return 'PROCESS';
  if (lower.startsWith('/')) return 'FILE';
  return 'ENTITY';
}

export function buildSnapshotFromEdges(
  edges: GraphEdgeDto[],
  merkleRoot = 'c262c910078bc2aa5ef9b024f181f29a8f1f8b3c0bc2a8bb88ff144cd664e9a1',
  merkleVerified = true
): GraphSnapshotDto {
  const nodeMap = new Map<string, GraphNodeDto>();
  for (const e of edges) {
    const touch = (id: string, isSrc: boolean) => {
      let node = nodeMap.get(id);
      if (!node) {
        node = {
          id,
          name: id,
          entityType: classifyEntityType(id),
          inDegree: 0,
          outDegree: 0,
          maxAnomalyScore: 0,
          attackInvolved: false,
          firstSeen: e.timestamp,
          lastSeen: e.timestamp,
        };
        nodeMap.set(id, node);
      }
      if (isSrc) node.outDegree += 1;
      else node.inDegree += 1;
      node.maxAnomalyScore = Math.max(node.maxAnomalyScore, e.anomalyScore);
      if (e.isAttack) node.attackInvolved = true;
      if (e.timestamp < node.firstSeen) node.firstSeen = e.timestamp;
      if (e.timestamp > node.lastSeen) node.lastSeen = e.timestamp;
    };
    touch(e.source, true);
    touch(e.target, false);
  }
  return {
    nodes: Array.from(nodeMap.values()),
    edges,
    totalEvents: edges.length,
    totalEntities: nodeMap.size,
    anomalousEvents: edges.filter((e) => e.isAttack).length,
    merkleRoot,
    merkleVerified,
    neo4jConnected: false,
  };
}

export function buildDemoStats(): GraphStatsDto {
  const bySource: Record<string, number> = {};
  const bySeverity: Record<string, number> = {};
  const byMitreTactic: Record<string, number> = {};
  const entities = new Set<string>();
  let anomalous = 0;
  let critical = 0;

  for (const e of DEMO_EDGES) {
    entities.add(e.source);
    entities.add(e.target);
    if (e.isAttack) anomalous++;
    if (e.severity === 'CRITICAL') critical++;
    bySource[e.sourceFormat] = (bySource[e.sourceFormat] ?? 0) + 1;
    bySeverity[e.severity] = (bySeverity[e.severity] ?? 0) + 1;
    byMitreTactic[e.mitreTactic] = (byMitreTactic[e.mitreTactic] ?? 0) + 1;
  }

  return {
    totalEvents: DEMO_EDGES.length,
    totalEntities: entities.size,
    anomalousEvents: anomalous,
    normalEvents: DEMO_EDGES.length - anomalous,
    criticalEvents: critical,
    merkleRoot: '004804b978b27d39af5ee07d63b7a8c2f4cab1273aec88190d2a5c34be21e0f9',
    merkleVerified: true,
    neo4jConnected: false,
    bySource,
    bySeverity,
    byMitreTactic,
  };
}

export const DEMO_INCIDENTS: IncidentSummaryDto[] = [
  {
    targetNode: '198.51.100.77',
    topPatientZero: '185.220.101.4',
    confidence: 0.96,
    maxAnomalyScore: 0.97,
    hopCount: 6,
    severity: 'CRITICAL',
    primaryMitreTactic: 'TA0001 Initial Access (T1190 Exploit Public-Facing Application)',
    detectedAt: ts(660),
  },
  {
    targetNode: '149.171.126.18',
    topPatientZero: '175.45.176.3',
    confidence: 0.91,
    maxAnomalyScore: 0.9,
    hopCount: 2,
    severity: 'CRITICAL',
    primaryMitreTactic: 'TA0043 Reconnaissance (T1595 Active Scanning)',
    detectedAt: ts(780),
  },
];

export function buildDemoRootCauseAnalysis(targetNode: string): IncidentAnalysisResponse {
  if (targetNode === '149.171.126.18') {
    const chain = DEMO_EDGES.slice(11, 13);
    return {
      targetNode,
      deltaSeconds: 172800,
      threshold: 0.55,
      temporalConstraintsVerified: true,
      prunedBenignEdgesCount: 3,
      rankedRootCauses: [
        {
          rank: 1,
          patientZero: '175.45.176.3',
          patientZeroType: 'EXTERNAL_IP',
          targetNode,
          confidence: 0.91,
          avgAnomalyScore: 0.875,
          maxAnomalyScore: 0.9,
          hopCount: 2,
          entryTimestamp: chain[0].timestamp,
          targetTimestamp: chain[1].timestamp,
          mitreStages: ['TA0043 Reconnaissance (T1595 Active Scanning)', 'TA0001 Initial Access (T1190 Exploit Public-Facing Application)'],
          causalChain: chain.map((e, i) => ({
            stepNumber: i + 1,
            edgeId: e.id,
            source: e.source,
            relationship: e.relationship,
            target: e.target,
            timestamp: e.timestamp,
            anomalyScore: e.anomalyScore,
            severity: e.severity,
            mitreTactic: e.mitreTactic,
            mitreTechnique: e.mitreTechnique,
            eventHash: e.eventHash,
            deltaFromPreviousSeconds: i === 0 ? 0 : 60,
          })),
        },
      ],
      copilotBriefing: {
        title: 'Root Cause Isolated: 175.45.176.3 -> 149.171.126.18',
        severity: 'CRITICAL',
        executiveSummary:
          "Probable Patient Zero identified as '175.45.176.3' with 91.0% confidence (peak Isolation Forest score: 0.90 across 2 causal hops).",
        attackNarrative:
          'Active external scanning from 175.45.176.3 pivoted through staging node 175.45.176.2 to launch an HTTP exploit against internal server 149.171.126.18.',
        mitreTactics: ['TA0043 Reconnaissance (T1595)', 'TA0001 Initial Access (T1190)'],
        recommendedActions: [
          'Block external scanner IP 175.45.176.3/32 and 175.45.176.2/32 at perimeter firewall.',
          'Inspect web server access logs on 149.171.126.18 and patch vulnerable endpoint.',
        ],
      },
    };
  }

  const chain = [DEMO_EDGES[3], DEMO_EDGES[4], DEMO_EDGES[5], DEMO_EDGES[6], DEMO_EDGES[7], DEMO_EDGES[9], DEMO_EDGES[10]];
  return {
    targetNode: '198.51.100.77',
    deltaSeconds: 172800,
    threshold: 0.55,
    temporalConstraintsVerified: true,
    prunedBenignEdgesCount: 3,
    rankedRootCauses: [
      {
        rank: 1,
        patientZero: '185.220.101.4',
        patientZeroType: 'EXTERNAL_IP',
        targetNode: '198.51.100.77',
        confidence: 0.96,
        avgAnomalyScore: 0.896,
        maxAnomalyScore: 0.97,
        hopCount: chain.length,
        entryTimestamp: chain[0].timestamp,
        targetTimestamp: chain[chain.length - 1].timestamp,
        mitreStages: [
          'TA0001 Initial Access (T1190 Exploit Public-Facing Application)',
          'TA0002 Execution (T1059 Command and Scripting Interpreter)',
          'TA0006 Credential Access (T1003 OS Credential Dumping)',
          'TA0008 Lateral Movement (T1021 Remote Services)',
          'TA0010 Exfiltration (T1041 Exfiltration Over C2 Channel)',
        ],
        causalChain: chain.map((e, i) => ({
          stepNumber: i + 1,
          edgeId: e.id,
          source: e.source,
          relationship: e.relationship,
          target: e.target,
          timestamp: e.timestamp,
          anomalyScore: e.anomalyScore,
          severity: e.severity,
          mitreTactic: e.mitreTactic,
          mitreTechnique: e.mitreTechnique,
          eventHash: e.eventHash,
          deltaFromPreviousSeconds: i === 0 ? 0 : 80,
        })),
      },
    ],
    copilotBriefing: {
      title: 'Root Cause Isolated: 185.220.101.4 -> 198.51.100.77',
      severity: 'CRITICAL',
      executiveSummary:
        "Probable Patient Zero identified as '185.220.101.4' with 96.0% confidence (peak Isolation Forest score: 0.97 across 7 causal hops).",
      attackNarrative:
        'AI Forensic Copilot reconstructed a 7-hop multi-stage APT intrusion strictly satisfying T_parent <= T_child <= T_parent + Δt while pruning 3 benign background events.\nInitial external exploit from 185.220.101.4 compromised workstation 10.40.182.15, spawned encoded PowerShell via outlook.exe, dumped credentials from lsass.exe, moved laterally via SMB (445) to DB host 149.171.126.16, staged /opt/db/customer_dump.zip, and exfiltrated to C2 198.51.100.77:4444.',
      mitreTactics: [
        'TA0001 Initial Access',
        'TA0002 Execution',
        'TA0006 Credential Access',
        'TA0008 Lateral Movement',
        'TA0010 Exfiltration',
      ],
      recommendedActions: [
        'Isolate Patient Zero IP 185.220.101.4 and block outbound C2 destination 198.51.100.77:4444.',
        'Quarantine workstation 10.40.182.15 and DB host 149.171.126.16; force Kerberos TGT reset.',
        'Archive SHA-256 Merkle ledger proof for DFIR chain-of-custody reporting.',
      ],
    },
  };
}

export function buildDemoMerkleStatus(tampered = false): MerkleStatusResponseDto {
  const anchored = '004804b978b27d39af5ee07d63b7a8c2f4cab1273aec88190d2a5c34be21e0f9';
  const current = tampered ? 'deadbeef9911a4f7002b8e4c19a77c5290d11e2b334f667a8899001122334455' : anchored;
  return {
    anchoredRoot: anchored,
    currentComputedRoot: current,
    totalLeaves: DEMO_EDGES.length,
    integrityValid: !tampered,
    tamperedLeafIndex: tampered ? 3 : null,
    statusMessage: tampered
      ? 'TAMPER DETECTED at leaf #3: Recomputed root (deadbeef9911...) diverges from anchored root (004804b978b2...).'
      : `Cryptographic verification passed: All ${DEMO_EDGES.length} event leaves match anchored SHA-256 Merkle root.`,
    recentEntries: DEMO_EDGES.slice()
      .reverse()
      .map((e, idx) => ({
        index: DEMO_EDGES.length - 1 - idx,
        timestamp: e.timestamp,
        subject: tampered && e.leafIndex === 3 ? 'TAMPERED_BENIGN_PROCESS' : e.source,
        relationship: e.relationship,
        object: e.target,
        leafHash: e.eventHash,
        recomputedHash: tampered && e.leafIndex === 3 ? 'deadbeef00000000000000000000000000000000000000000000000000000000' : e.eventHash,
        valid: !(tampered && e.leafIndex === 3),
        canonicalJson: JSON.stringify({
          timestamp: e.timestamp,
          subject: tampered && e.leafIndex === 3 ? 'TAMPERED_BENIGN_PROCESS' : e.source,
          relationship: e.relationship,
          object: e.target,
        }),
      })),
  };
}
