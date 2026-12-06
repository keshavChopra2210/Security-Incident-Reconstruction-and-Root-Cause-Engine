package com.forensic.ingestion.domain;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public class GraphModels {

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class GraphNodeDto {
        private String id;
        private String name;
        private String entityType; // EXTERNAL_IP, INTERNAL_HOST, PROCESS, FILE, USER, SOCKET
        private int inDegree;
        private int outDegree;
        private double maxAnomalyScore;
        private boolean attackInvolved;
        private Instant firstSeen;
        private Instant lastSeen;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class GraphEdgeDto {
        private String id;
        private String source;
        private String target;
        private String relationship;
        private Instant timestamp;
        private String eventHash;
        private int leafIndex;
        private double anomalyScore;
        private String severity;
        private String mitreTactic;
        private String mitreTechnique;
        private String sourceFormat;
        private boolean isAttack;
        private Map<String, Object> metadata;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class GraphSnapshotDto {
        private List<GraphNodeDto> nodes;
        private List<GraphEdgeDto> edges;
        private int totalEvents;
        private int totalEntities;
        private int anomalousEvents;
        private String merkleRoot;
        private boolean merkleVerified;
        private boolean neo4jConnected;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class GraphStatsDto {
        private int totalEvents;
        private int totalEntities;
        private int anomalousEvents;
        private int normalEvents;
        private int criticalEvents;
        private String merkleRoot;
        private boolean merkleVerified;
        private boolean neo4jConnected;
        private Map<String, Long> bySource;
        private Map<String, Long> bySeverity;
        private Map<String, Long> byMitreTactic;
    }
}
