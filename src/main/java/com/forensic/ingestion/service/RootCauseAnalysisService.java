package com.forensic.ingestion.service;

import com.forensic.ingestion.domain.AnalysisModels.CausalHopDto;
import com.forensic.ingestion.domain.AnalysisModels.CopilotBriefingDto;
import com.forensic.ingestion.domain.AnalysisModels.IncidentAnalysisResponse;
import com.forensic.ingestion.domain.AnalysisModels.IncidentSummaryDto;
import com.forensic.ingestion.domain.AnalysisModels.RootCauseCandidateDto;
import com.forensic.ingestion.domain.GraphModels.GraphEdgeDto;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Phase 4 Root Cause Reconstruction Engine:
 * Implements Heuristic Backward Depth-First Search (SRS §2.1 Step 5) starting from a terminal
 * alert node N_alert, pruning edges below anomaly threshold tau, and strictly enforcing
 * temporal causality constraints: T_parent <= T_child <= T_parent + deltaT.
 */
@Service
public class RootCauseAnalysisService {

    private final GraphStorageService graphStorageService;
    private final long defaultDeltaSeconds;
    private final double defaultThreshold;

    public RootCauseAnalysisService(
            GraphStorageService graphStorageService,
            @Value("${forensic.analysis.default-delta-seconds:172800}") long defaultDeltaSeconds,
            @Value("${forensic.analysis.default-anomaly-threshold:0.55}") double defaultThreshold
    ) {
        this.graphStorageService = graphStorageService;
        this.defaultDeltaSeconds = defaultDeltaSeconds;
        this.defaultThreshold = defaultThreshold;
    }

    public IncidentAnalysisResponse traceRootCause(String targetNode, Double thresholdOpt, Long deltaSecondsOpt) {
        double threshold = thresholdOpt != null ? thresholdOpt : defaultThreshold;
        long deltaSeconds = deltaSecondsOpt != null ? deltaSecondsOpt : defaultDeltaSeconds;

        List<GraphEdgeDto> allEdges = graphStorageService.getAllEdges();
        Map<String, List<GraphEdgeDto>> incomingByTarget = new HashMap<>();
        int prunedCount = 0;

        for (GraphEdgeDto e : allEdges) {
            if (e.getAnomalyScore() < threshold) {
                prunedCount++;
                continue;
            }
            incomingByTarget.computeIfAbsent(e.getTarget(), k -> new ArrayList<>()).add(e);
        }

        // Prioritize edges with highest Isolation Forest anomaly weight at every vertex
        for (List<GraphEdgeDto> list : incomingByTarget.values()) {
            list.sort(Comparator.comparingDouble(GraphEdgeDto::getAnomalyScore).reversed()
                    .thenComparing(GraphEdgeDto::getTimestamp));
        }

        List<List<GraphEdgeDto>> discoveredReversedChains = new ArrayList<>();
        Set<String> visitedInPath = new HashSet<>();
        visitedInPath.add(targetNode);

        dfsBackward(
                targetNode,
                null,
                deltaSeconds,
                new ArrayList<>(),
                visitedInPath,
                incomingByTarget,
                discoveredReversedChains,
                12
        );

        List<RootCauseCandidateDto> candidates = new ArrayList<>();
        for (List<GraphEdgeDto> revChain : discoveredReversedChains) {
            List<GraphEdgeDto> chronological = new ArrayList<>(revChain);
            Collections.reverse(chronological);
            candidates.add(buildCandidate(targetNode, chronological));
        }

        candidates.sort(Comparator.comparingDouble(RootCauseCandidateDto::getConfidence).reversed()
                .thenComparingInt(RootCauseCandidateDto::getHopCount).reversed());

        // Deduplicate by patientZero keeping strongest path, assign ranks
        Map<String, RootCauseCandidateDto> dedup = new HashMap<>();
        List<RootCauseCandidateDto> ranked = new ArrayList<>();
        for (RootCauseCandidateDto c : candidates) {
            if (!dedup.containsKey(c.getPatientZero())) {
                dedup.put(c.getPatientZero(), c);
                c.setRank(ranked.size() + 1);
                ranked.add(c);
            }
            if (ranked.size() >= 5) break;
        }

        CopilotBriefingDto briefing = buildCopilotBriefing(targetNode, ranked, prunedCount, deltaSeconds);

        return IncidentAnalysisResponse.builder()
                .targetNode(targetNode)
                .deltaSeconds(deltaSeconds)
                .threshold(threshold)
                .temporalConstraintsVerified(true)
                .prunedBenignEdgesCount(prunedCount)
                .rankedRootCauses(ranked)
                .copilotBriefing(briefing)
                .build();
    }

    public List<IncidentSummaryDto> discoverIncidents(Double thresholdOpt, Long deltaSecondsOpt) {
        double threshold = thresholdOpt != null ? thresholdOpt : defaultThreshold;
        List<GraphEdgeDto> allEdges = graphStorageService.getAllEdges();

        // Find terminal or high-anomaly target nodes
        Set<String> hasAnomalousOutgoing = new HashSet<>();
        Map<String, GraphEdgeDto> maxEdgePerTarget = new HashMap<>();

        for (GraphEdgeDto e : allEdges) {
            if (e.getAnomalyScore() >= threshold) {
                hasAnomalousOutgoing.add(e.getSource());
                maxEdgePerTarget.merge(e.getTarget(), e, (a, b) ->
                        a.getAnomalyScore() >= b.getAnomalyScore() ? a : b);
            }
        }

        List<Map.Entry<String, GraphEdgeDto>> targets = new ArrayList<>(maxEdgePerTarget.entrySet());
        // Prioritize terminal alert nodes (no outgoing anomalous edge) and highest anomaly score
        targets.sort((a, b) -> {
            boolean aTerminal = !hasAnomalousOutgoing.contains(a.getKey());
            boolean bTerminal = !hasAnomalousOutgoing.contains(b.getKey());
            if (aTerminal != bTerminal) return aTerminal ? -1 : 1;
            return Double.compare(b.getValue().getAnomalyScore(), a.getValue().getAnomalyScore());
        });

        List<IncidentSummaryDto> summaries = new ArrayList<>();
        for (Map.Entry<String, GraphEdgeDto> entry : targets) {
            String target = entry.getKey();
            IncidentAnalysisResponse analysis = traceRootCause(target, threshold, deltaSecondsOpt);
            if (analysis.getRankedRootCauses().isEmpty()) continue;

            RootCauseCandidateDto top = analysis.getRankedRootCauses().get(0);
            summaries.add(IncidentSummaryDto.builder()
                    .targetNode(target)
                    .topPatientZero(top.getPatientZero())
                    .confidence(top.getConfidence())
                    .maxAnomalyScore(top.getMaxAnomalyScore())
                    .hopCount(top.getHopCount())
                    .severity(AnomalyScoringClient.toSeverity(top.getMaxAnomalyScore()))
                    .primaryMitreTactic(top.getMitreStages().isEmpty() ? "Unknown" : top.getMitreStages().get(0))
                    .detectedAt(top.getTargetTimestamp())
                    .build());

            if (summaries.size() >= 8) break;
        }
        return summaries;
    }

    private void dfsBackward(
            String currentNode,
            GraphEdgeDto childEdge,
            long deltaSeconds,
            List<GraphEdgeDto> currentReversedPath,
            Set<String> visited,
            Map<String, List<GraphEdgeDto>> incomingByTarget,
            List<List<GraphEdgeDto>> results,
            int maxDepth
    ) {
        if (currentReversedPath.size() >= maxDepth) {
            results.add(new ArrayList<>(currentReversedPath));
            return;
        }

        List<GraphEdgeDto> candidates = incomingByTarget.getOrDefault(currentNode, List.of());
        boolean extended = false;

        for (GraphEdgeDto parentEdge : candidates) {
            if (visited.contains(parentEdge.getSource())) {
                continue;
            }
            if (childEdge != null && !satisfiesTemporalConstraint(parentEdge.getTimestamp(), childEdge.getTimestamp(), deltaSeconds)) {
                continue;
            }

            extended = true;
            visited.add(parentEdge.getSource());
            currentReversedPath.add(parentEdge);

            dfsBackward(
                    parentEdge.getSource(),
                    parentEdge,
                    deltaSeconds,
                    currentReversedPath,
                    visited,
                    incomingByTarget,
                    results,
                    maxDepth
            );

            currentReversedPath.remove(currentReversedPath.size() - 1);
            visited.remove(parentEdge.getSource());

            if (results.size() >= 25) {
                return;
            }
        }

        if (!extended && !currentReversedPath.isEmpty()) {
            results.add(new ArrayList<>(currentReversedPath));
        }
    }

    /**
     * Enforces SRS §2.1 Step 3 & PPT Slide 8 causality invariant:
     * T_parent <= T_child <= T_parent + deltaT
     */
    public boolean satisfiesTemporalConstraint(Instant parentTs, Instant childTs, long deltaSeconds) {
        if (parentTs == null || childTs == null) return false;
        long diffSeconds = Duration.between(parentTs, childTs).getSeconds();
        return diffSeconds >= 0 && diffSeconds <= deltaSeconds;
    }

    private RootCauseCandidateDto buildCandidate(String targetNode, List<GraphEdgeDto> chain) {
        GraphEdgeDto first = chain.get(0);
        GraphEdgeDto last = chain.get(chain.size() - 1);
        String patientZero = first.getSource();
        String pzType = GraphStorageService.classifyEntityType(patientZero);

        double sumScore = 0.0;
        double maxScore = 0.0;
        Set<String> mitreStages = new LinkedHashSet<>();
        List<CausalHopDto> hops = new ArrayList<>();

        Instant prevTs = null;
        for (int i = 0; i < chain.size(); i++) {
            GraphEdgeDto e = chain.get(i);
            sumScore += e.getAnomalyScore();
            maxScore = Math.max(maxScore, e.getAnomalyScore());
            mitreStages.add(e.getMitreTactic() + " (" + e.getMitreTechnique() + ")");
            long deltaSec = prevTs == null ? 0L : Math.max(0L, Duration.between(prevTs, e.getTimestamp()).getSeconds());
            prevTs = e.getTimestamp();

            hops.add(CausalHopDto.builder()
                    .stepNumber(i + 1)
                    .edgeId(e.getId())
                    .source(e.getSource())
                    .relationship(e.getRelationship())
                    .target(e.getTarget())
                    .timestamp(e.getTimestamp())
                    .anomalyScore(e.getAnomalyScore())
                    .severity(e.getSeverity())
                    .mitreTactic(e.getMitreTactic())
                    .mitreTechnique(e.getMitreTechnique())
                    .eventHash(e.getEventHash())
                    .deltaFromPreviousSeconds(deltaSec)
                    .build());
        }

        double avgScore = sumScore / chain.size();
        double originBonus = ("EXTERNAL_IP".equals(pzType) || first.getMitreTactic().contains("Initial Access")
                || first.getMitreTactic().contains("Reconnaissance")) ? 1.0 : 0.7;
        double confidence = Math.min(0.99, Math.round((0.45 * maxScore + 0.35 * avgScore + 0.20 * originBonus) * 10000.0) / 10000.0);

        return RootCauseCandidateDto.builder()
                .rank(0)
                .patientZero(patientZero)
                .patientZeroType(pzType)
                .targetNode(targetNode)
                .confidence(confidence)
                .avgAnomalyScore(Math.round(avgScore * 10000.0) / 10000.0)
                .maxAnomalyScore(Math.round(maxScore * 10000.0) / 10000.0)
                .hopCount(chain.size())
                .entryTimestamp(first.getTimestamp())
                .targetTimestamp(last.getTimestamp())
                .mitreStages(new ArrayList<>(mitreStages))
                .causalChain(hops)
                .build();
    }

    private CopilotBriefingDto buildCopilotBriefing(
            String targetNode,
            List<RootCauseCandidateDto> ranked,
            int prunedCount,
            long deltaSeconds
    ) {
        if (ranked.isEmpty()) {
            return CopilotBriefingDto.builder()
                    .title("No Anomalous Causal Chain Found for " + targetNode)
                    .severity("NORMAL")
                    .executiveSummary("Backward DFS evaluated incoming causality paths within " + deltaSeconds + "s window and pruned "
                            + prunedCount + " benign baseline edges. No anomalous root-cause chain exceeded threshold.")
                    .attackNarrative("Target entity " + targetNode + " exhibits only baseline activity under the current anomaly threshold.")
                    .mitreTactics(List.of("Benign Baseline"))
                    .recommendedActions(List.of("Continue baseline monitoring.", "Lower anomaly threshold tau if investigating subtle slow-and-low activity."))
                    .build();
        }

        RootCauseCandidateDto top = ranked.get(0);
        String severity = AnomalyScoringClient.toSeverity(top.getMaxAnomalyScore());
        long spanSec = Duration.between(top.getEntryTimestamp(), top.getTargetTimestamp()).getSeconds();

        StringBuilder narrative = new StringBuilder();
        narrative.append(String.format(
                "AI Forensic Copilot reconstructed a %d-hop causal intrusion path terminating at '%s' across a %d-second window "
                + "(strictly satisfying T_parent <= T_child <= T_parent + %ds while pruning %d low-anomaly background edges).\n\n",
                top.getHopCount(), targetNode, spanSec, deltaSeconds, prunedCount));

        for (CausalHopDto hop : top.getCausalChain()) {
            narrative.append(String.format(
                    "Step %d [%s | Score %.2f | %s]: %s --[%s]--> %s\n",
                    hop.getStepNumber(), hop.getSeverity(), hop.getAnomalyScore(),
                    hop.getMitreTactic(), hop.getSource(), hop.getRelationship(), hop.getTarget()));
        }

        List<String> actions = new ArrayList<>();
        actions.add("Isolate Patient Zero / initial entry entity: " + top.getPatientZero() + " (" + top.getPatientZeroType() + ")");
        actions.add("Quarantine impacted terminal target: " + targetNode + " and revoke exposed session credentials.");
        actions.add("Preserve SHA-256 Merkle Ledger root and export forensic audit proof for legal chain-of-custody.");
        if (top.getMitreStages().stream().anyMatch(s -> s.contains("Credential"))) {
            actions.add("Force immediate credential rotation / Kerberos TGT reset for affected accounts.");
        }

        return CopilotBriefingDto.builder()
                .title("Root Cause Isolated: " + top.getPatientZero() + " -> " + targetNode)
                .severity(severity)
                .executiveSummary(String.format(
                        "Probable Patient Zero identified as '%s' with %.1f%% confidence (peak Isolation Forest score: %.2f across %d causal hops).",
                        top.getPatientZero(), top.getConfidence() * 100.0, top.getMaxAnomalyScore(), top.getHopCount()))
                .attackNarrative(narrative.toString().trim())
                .mitreTactics(top.getMitreStages())
                .recommendedActions(actions)
                .build();
    }
}
