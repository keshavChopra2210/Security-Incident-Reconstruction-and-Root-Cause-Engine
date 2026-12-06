package com.forensic.ingestion.service;

import com.forensic.ingestion.domain.GraphModels.GraphEdgeDto;
import com.forensic.ingestion.domain.GraphModels.GraphNodeDto;
import com.forensic.ingestion.domain.GraphModels.GraphSnapshotDto;
import com.forensic.ingestion.domain.GraphModels.GraphStatsDto;
import com.forensic.ingestion.domain.NormalizedEvent;
import com.forensic.ingestion.domain.RawLogPayload.LogSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.neo4j.core.Neo4jClient;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/**
 * Persists normalized forensic events to Neo4j AuraDB via Cypher MERGE/CREATE
 * while maintaining a synchronized thread-safe graph mirror for real-time
 * topological feature extraction, DFS root-cause traversal, and Cytoscape UI rendering.
 */
@Service
public class GraphStorageService {

    private static final Pattern IPV4_PATTERN = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}(:\\d+)?$");

    private final Neo4jClient neo4jClient;
    private final boolean neo4jEnabled;
    private final List<GraphEdgeDto> edgeStore = new CopyOnWriteArrayList<>();
    private final AtomicInteger edgeSequence = new AtomicInteger(0);
    private volatile boolean lastNeo4jStatus = false;

    public GraphStorageService(@Nullable Neo4jClient neo4jClient) {
        this(neo4jClient, true);
    }

    @Autowired
    public GraphStorageService(
            @Nullable Neo4jClient neo4jClient,
            @Value("${forensic.neo4j.enabled:true}") boolean neo4jEnabled
    ) {
        this.neo4jClient = neo4jClient;
        this.neo4jEnabled = neo4jEnabled;
    }

    public boolean saveEvent(NormalizedEvent event, String eventHash) {
        return saveEvent(
                event,
                eventHash,
                -1,
                0.15,
                "NORMAL",
                "Benign Baseline",
                "Normal Telemetry",
                null
        );
    }

    public boolean saveEvent(
            NormalizedEvent event,
            String eventHash,
            int leafIndex,
            double anomalyScore,
            String severity,
            String mitreTactic,
            String mitreTechnique,
            LogSource source
    ) {
        String relType = sanitizeRel(event.getRelationship());
        String edgeId = "edge-" + edgeSequence.incrementAndGet();
        Instant ts = event.getTimestamp() != null ? event.getTimestamp() : Instant.now();
        boolean isAttack = anomalyScore >= 0.55 || relType.startsWith("ATTACK_");

        GraphEdgeDto dto = GraphEdgeDto.builder()
                .id(edgeId)
                .source(event.getSubject())
                .target(event.getObject())
                .relationship(relType)
                .timestamp(ts)
                .eventHash(eventHash)
                .leafIndex(leafIndex)
                .anomalyScore(anomalyScore)
                .severity(severity != null ? severity : AnomalyScoringClient.toSeverity(anomalyScore))
                .mitreTactic(mitreTactic != null ? mitreTactic : "Benign Baseline")
                .mitreTechnique(mitreTechnique != null ? mitreTechnique : "Normal Telemetry")
                .sourceFormat(source != null ? source.name() : "UNKNOWN")
                .isAttack(isAttack)
                .metadata(event.getMetadata() != null ? new HashMap<>(event.getMetadata()) : new HashMap<>())
                .build();

        edgeStore.add(dto);

        String subjectType = classifyEntityType(event.getSubject());
        String objectType = classifyEntityType(event.getObject());

        String cypher = String.format(
                "MERGE (s:Entity {name: $subject}) " +
                "SET s.entityType = $subjectType " +
                "MERGE (o:Entity {name: $object}) " +
                "SET o.entityType = $objectType " +
                "CREATE (s)-[r:%s {" +
                "  edgeId: $edgeId, " +
                "  timestamp: $timestamp, " +
                "  epochMillis: $epochMillis, " +
                "  eventHash: $eventHash, " +
                "  leafIndex: $leafIndex, " +
                "  anomalyScore: $anomalyScore, " +
                "  severity: $severity, " +
                "  mitreTactic: $mitreTactic, " +
                "  mitreTechnique: $mitreTechnique, " +
                "  sourceFormat: $sourceFormat" +
                "}]->(o)", relType);

        if (neo4jClient == null || !neo4jEnabled) {
            lastNeo4jStatus = false;
            return false;
        }

        try {
            neo4jClient.query(cypher)
                    .bind(event.getSubject()).to("subject")
                    .bind(subjectType).to("subjectType")
                    .bind(event.getObject()).to("object")
                    .bind(objectType).to("objectType")
                    .bind(edgeId).to("edgeId")
                    .bind(ts.toString()).to("timestamp")
                    .bind(ts.toEpochMilli()).to("epochMillis")
                    .bind(eventHash != null ? eventHash : "").to("eventHash")
                    .bind(leafIndex).to("leafIndex")
                    .bind(anomalyScore).to("anomalyScore")
                    .bind(dto.getSeverity()).to("severity")
                    .bind(dto.getMitreTactic()).to("mitreTactic")
                    .bind(dto.getMitreTechnique()).to("mitreTechnique")
                    .bind(dto.getSourceFormat()).to("sourceFormat")
                    .run();
            lastNeo4jStatus = true;
            return true;
        } catch (Exception e) {
            lastNeo4jStatus = false;
            System.err.println("Neo4j persistence warning (stored in local graph mirror): " + e.getMessage());
            return false;
        }
    }

    public int countInDegree(String entity) {
        return (int) edgeStore.stream().filter(e -> entity.equals(e.getTarget())).count();
    }

    public int countOutDegree(String entity) {
        return (int) edgeStore.stream().filter(e -> entity.equals(e.getSource())).count();
    }

    public double computeEntityRarity(String entity) {
        long appearances = edgeStore.stream()
                .filter(e -> entity.equals(e.getSource()) || entity.equals(e.getTarget()))
                .count();
        double smoothing = edgeStore.size() < 20 ? 4.0 : 2.0;
        return Math.min(1.0, 1.0 / (smoothing + appearances));
    }

    public double computePortOrRelRarity(String relationship, Map<String, Object> metadata) {
        String dport = metadata != null && metadata.get("dport") != null ? metadata.get("dport").toString().trim() : "";
        if (Set.of("53", "80", "443", "21", "22", "25", "123").contains(dport)
                && (relationship == null || !relationship.startsWith("ATTACK_"))) {
            return 0.12;
        }
        if (edgeStore.isEmpty()) return 0.25;
        long matches = edgeStore.stream().filter(e -> {
            if (!dport.isEmpty() && e.getMetadata() != null && dport.equals(String.valueOf(e.getMetadata().get("dport")))) {
                return true;
            }
            return relationship != null && relationship.equals(e.getRelationship());
        }).count();
        double smoothing = edgeStore.size() < 20 ? 3.0 : 1.0;
        return Math.min(1.0, 1.0 / (smoothing + matches));
    }

    public List<GraphEdgeDto> getAllEdges() {
        List<GraphEdgeDto> sorted = new ArrayList<>(edgeStore);
        sorted.sort(Comparator.comparing(GraphEdgeDto::getTimestamp));
        return sorted;
    }

    public void updateEdgeScore(String edgeId, double newScore, String newSeverity) {
        for (GraphEdgeDto e : edgeStore) {
            if (edgeId.equals(e.getId())) {
                e.setAnomalyScore(newScore);
                e.setSeverity(newSeverity);
                e.setAttack(newScore >= 0.55 || e.getRelationship().startsWith("ATTACK_"));
                if (neo4jClient == null || !neo4jEnabled) {
                    lastNeo4jStatus = false;
                    return;
                }

        try {
                    neo4jClient.query(
                            "MATCH ()-[r {edgeId: $edgeId}]->() SET r.anomalyScore = $score, r.severity = $severity")
                            .bind(edgeId).to("edgeId")
                            .bind(newScore).to("score")
                            .bind(newSeverity).to("severity")
                            .run();
                } catch (Exception ignored) {
                    // local mirror updated
                }
                break;
            }
        }
    }

    public GraphSnapshotDto buildSnapshot(
            double minScore,
            boolean attackOnly,
            String sourceFilter,
            String merkleRoot,
            boolean merkleVerified
    ) {
        List<GraphEdgeDto> filteredEdges = edgeStore.stream()
                .filter(e -> e.getAnomalyScore() >= minScore)
                .filter(e -> !attackOnly || e.isAttack())
                .filter(e -> sourceFilter == null || sourceFilter.isBlank() || "ALL".equalsIgnoreCase(sourceFilter)
                        || sourceFilter.equalsIgnoreCase(e.getSourceFormat()))
                .sorted(Comparator.comparing(GraphEdgeDto::getTimestamp))
                .toList();

        Map<String, GraphNodeDto> nodeMap = new LinkedHashMap<>();
        for (GraphEdgeDto edge : filteredEdges) {
            updateNodeFromEdge(nodeMap, edge.getSource(), edge, true);
            updateNodeFromEdge(nodeMap, edge.getTarget(), edge, false);
        }

        int anomalousCount = (int) edgeStore.stream().filter(GraphEdgeDto::isAttack).count();

        return GraphSnapshotDto.builder()
                .nodes(new ArrayList<>(nodeMap.values()))
                .edges(filteredEdges)
                .totalEvents(edgeStore.size())
                .totalEntities(nodeMap.size())
                .anomalousEvents(anomalousCount)
                .merkleRoot(merkleRoot)
                .merkleVerified(merkleVerified)
                .neo4jConnected(lastNeo4jStatus)
                .build();
    }

    public GraphStatsDto buildStats(String merkleRoot, boolean merkleVerified) {
        Map<String, Long> bySource = new LinkedHashMap<>();
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        Map<String, Long> byMitre = new LinkedHashMap<>();

        int anomalous = 0;
        int critical = 0;
        Map<String, Boolean> entities = new HashMap<>();

        for (GraphEdgeDto e : edgeStore) {
            entities.put(e.getSource(), true);
            entities.put(e.getTarget(), true);
            if (e.isAttack()) anomalous++;
            if ("CRITICAL".equalsIgnoreCase(e.getSeverity())) critical++;
            bySource.merge(e.getSourceFormat(), 1L, Long::sum);
            bySeverity.merge(e.getSeverity(), 1L, Long::sum);
            byMitre.merge(e.getMitreTactic(), 1L, Long::sum);
        }

        return GraphStatsDto.builder()
                .totalEvents(edgeStore.size())
                .totalEntities(entities.size())
                .anomalousEvents(anomalous)
                .normalEvents(edgeStore.size() - anomalous)
                .criticalEvents(critical)
                .merkleRoot(merkleRoot)
                .merkleVerified(merkleVerified)
                .neo4jConnected(checkNeo4jConnectivity())
                .bySource(bySource)
                .bySeverity(bySeverity)
                .byMitreTactic(byMitre)
                .build();
    }

    public boolean checkNeo4jConnectivity() {
        if (neo4jClient == null || !neo4jEnabled) {
            lastNeo4jStatus = false;
            return false;
        }

        try {
            neo4jClient.query("RETURN 1 AS ok").fetch().one();
            lastNeo4jStatus = true;
            return true;
        } catch (Exception e) {
            lastNeo4jStatus = false;
            return false;
        }
    }

    public void clearGraph(boolean clearRemoteNeo4j) {
        edgeStore.clear();
        edgeSequence.set(0);
        if (clearRemoteNeo4j && neo4jClient != null && neo4jEnabled) {
            try {
                neo4jClient.query("MATCH (n:Entity) DETACH DELETE n").run();
            } catch (Exception ignored) {
                // ignore if offline
            }
        }
    }

    public static String classifyEntityType(String entity) {
        if (entity == null || entity.isBlank()) return "ENTITY";
        String lower = entity.toLowerCase();
        if (IPV4_PATTERN.matcher(entity).matches()) {
            if (lower.startsWith("10.") || lower.startsWith("192.168.") || lower.startsWith("149.171.")
                    || lower.startsWith("172.16.") || lower.startsWith("59.166.")) {
                return "INTERNAL_HOST";
            }
            return "EXTERNAL_IP";
        }
        if (lower.startsWith("uid=") || lower.startsWith("user_id=") || lower.contains("admin\\") || lower.contains("corp\\")) {
            return "USER";
        }
        if (lower.contains("hklm\\") || lower.contains("hkcu\\")) {
            return "REGISTRY";
        }
        if (lower.endsWith(".exe") || lower.contains("\\bin\\") || lower.startsWith("/usr/bin/")
                || lower.startsWith("/bin/") || lower.contains("powershell") || lower.contains("bash")
                || lower.contains("python") || lower.contains("outlook") || lower.contains("winword")) {
            return "PROCESS";
        }
        if (lower.startsWith("/") || lower.contains(":\\") || lower.endsWith(".txt") || lower.endsWith(".zip")
                || lower.endsWith(".csv") || lower.endsWith(".dll") || lower.endsWith(".dmp")) {
            return "FILE";
        }
        return "ENTITY";
    }

    private void updateNodeFromEdge(Map<String, GraphNodeDto> nodeMap, String name, GraphEdgeDto edge, boolean isSource) {
        GraphNodeDto node = nodeMap.computeIfAbsent(name, n -> GraphNodeDto.builder()
                .id(n)
                .name(n)
                .entityType(classifyEntityType(n))
                .inDegree(0)
                .outDegree(0)
                .maxAnomalyScore(0.0)
                .attackInvolved(false)
                .firstSeen(edge.getTimestamp())
                .lastSeen(edge.getTimestamp())
                .build());

        if (isSource) {
            node.setOutDegree(node.getOutDegree() + 1);
        } else {
            node.setInDegree(node.getInDegree() + 1);
        }
        if (edge.getAnomalyScore() > node.getMaxAnomalyScore()) {
            node.setMaxAnomalyScore(edge.getAnomalyScore());
        }
        if (edge.isAttack()) {
            node.setAttackInvolved(true);
        }
        if (edge.getTimestamp().isBefore(node.getFirstSeen())) {
            node.setFirstSeen(edge.getTimestamp());
        }
        if (edge.getTimestamp().isAfter(node.getLastSeen())) {
            node.setLastSeen(edge.getTimestamp());
        }
    }

    private static String sanitizeRel(String rel) {
        if (rel == null || rel.isBlank()) return "RELATED_TO";
        return rel.toUpperCase().replaceAll("[^A-Z0-9_]", "_");
    }
}
