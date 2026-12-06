package com.forensic.ingestion.domain;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class IngestionResponse {
    private NormalizedEvent normalizedEvent;
    private String eventHash;
    private String merkleRoot;
    private Integer leafIndex;
    private Double anomalyScore;
    private String severity;
    private String mitreTactic;
    private String mitreTechnique;
    private String scoringEngine;
    private boolean neo4jPersisted;
}
