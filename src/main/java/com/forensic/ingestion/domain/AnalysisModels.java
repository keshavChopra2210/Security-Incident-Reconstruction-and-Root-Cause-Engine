package com.forensic.ingestion.domain;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.List;

public class AnalysisModels {

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class CausalHopDto {
        private int stepNumber;
        private String edgeId;
        private String source;
        private String relationship;
        private String target;
        private Instant timestamp;
        private double anomalyScore;
        private String severity;
        private String mitreTactic;
        private String mitreTechnique;
        private String eventHash;
        private long deltaFromPreviousSeconds;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class RootCauseCandidateDto {
        private int rank;
        private String patientZero;
        private String patientZeroType;
        private String targetNode;
        private double confidence;
        private double avgAnomalyScore;
        private double maxAnomalyScore;
        private int hopCount;
        private Instant entryTimestamp;
        private Instant targetTimestamp;
        private List<String> mitreStages;
        private List<CausalHopDto> causalChain;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class CopilotBriefingDto {
        private String title;
        private String severity;
        private String executiveSummary;
        private String attackNarrative;
        private List<String> mitreTactics;
        private List<String> recommendedActions;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class IncidentAnalysisResponse {
        private String targetNode;
        private long deltaSeconds;
        private double threshold;
        private boolean temporalConstraintsVerified;
        private int prunedBenignEdgesCount;
        private List<RootCauseCandidateDto> rankedRootCauses;
        private CopilotBriefingDto copilotBriefing;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class IncidentSummaryDto {
        private String targetNode;
        private String topPatientZero;
        private double confidence;
        private double maxAnomalyScore;
        private int hopCount;
        private String severity;
        private String primaryMitreTactic;
        private Instant detectedAt;
    }
}
