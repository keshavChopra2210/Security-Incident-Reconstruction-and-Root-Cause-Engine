package com.forensic.ingestion.controller;

import com.forensic.ingestion.domain.AnalysisModels.IncidentAnalysisResponse;
import com.forensic.ingestion.domain.AnalysisModels.IncidentSummaryDto;
import com.forensic.ingestion.domain.GraphModels.GraphEdgeDto;
import com.forensic.ingestion.domain.NormalizedEvent;
import com.forensic.ingestion.domain.RawLogPayload.LogSource;
import com.forensic.ingestion.service.AnomalyScoringClient;
import com.forensic.ingestion.service.AnomalyScoringClient.ScoringResult;
import com.forensic.ingestion.service.GraphStorageService;
import com.forensic.ingestion.service.RootCauseAnalysisService;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/analysis")
public class AnalysisController {

    private final RootCauseAnalysisService rootCauseService;
    private final GraphStorageService graphStorageService;
    private final AnomalyScoringClient anomalyScoringClient;

    public AnalysisController(
            RootCauseAnalysisService rootCauseService,
            GraphStorageService graphStorageService,
            AnomalyScoringClient anomalyScoringClient
    ) {
        this.rootCauseService = rootCauseService;
        this.graphStorageService = graphStorageService;
        this.anomalyScoringClient = anomalyScoringClient;
    }

    @GetMapping("/incidents")
    public ResponseEntity<List<IncidentSummaryDto>> getIncidents(
            @RequestParam(required = false) Double threshold,
            @RequestParam(required = false) Long deltaSeconds
    ) {
        return ResponseEntity.ok(rootCauseService.discoverIncidents(threshold, deltaSeconds));
    }

    @GetMapping("/root-cause")
    public ResponseEntity<IncidentAnalysisResponse> traceRootCause(
            @RequestParam String targetNode,
            @RequestParam(required = false) Double threshold,
            @RequestParam(required = false) Long deltaSeconds
    ) {
        return ResponseEntity.ok(rootCauseService.traceRootCause(targetNode, threshold, deltaSeconds));
    }

    @PostMapping("/rescore")
    public ResponseEntity<Map<String, Object>> rescoreGraphEdges() {
        List<GraphEdgeDto> edges = graphStorageService.getAllEdges();
        int updated = 0;
        for (GraphEdgeDto e : edges) {
            NormalizedEvent ev = NormalizedEvent.builder()
                    .timestamp(e.getTimestamp())
                    .subject(e.getSource())
                    .relationship(e.getRelationship())
                    .object(e.getTarget())
                    .metadata(e.getMetadata())
                    .build();

            LogSource src = null;
            try {
                if (e.getSourceFormat() != null && !"UNKNOWN".equals(e.getSourceFormat())) {
                    src = LogSource.valueOf(e.getSourceFormat());
                }
            } catch (Exception ignored) {
                // ignore
            }

            ScoringResult res = anomalyScoringClient.scoreEvent(
                    src,
                    ev,
                    Math.max(1, graphStorageService.countInDegree(e.getSource())),
                    Math.max(1, graphStorageService.countOutDegree(e.getSource())),
                    graphStorageService.computeEntityRarity(e.getSource()),
                    graphStorageService.computePortOrRelRarity(e.getRelationship(), e.getMetadata()),
                    1.0
            );
            graphStorageService.updateEdgeScore(e.getId(), res.anomalyScore(), res.severity());
            updated++;
        }
        return ResponseEntity.ok(Map.of("status", "RESCORED", "edgesUpdated", updated));
    }

    @GetMapping(value = "/ml-metrics", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> getMlMetrics() {
        try {
            String live = anomalyScoringClient.fetchRawEvaluationMetricsJson();
            if (live != null && !live.isBlank()) {
                return ResponseEntity.ok(live);
            }
            Path artifact = Path.of("ml-service", "artifacts", "evaluation_metrics.json");
            if (Files.exists(artifact)) {
                return ResponseEntity.ok(Files.readString(artifact));
            }
        } catch (Exception ignored) {
            // fall through to unavailable
        }
        return ResponseEntity.status(404).body("{\"error\":\"ML metrics unavailable\"}");
    }
}
