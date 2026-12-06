package com.forensic.ingestion.controller;

import com.forensic.ingestion.domain.GraphModels.GraphSnapshotDto;
import com.forensic.ingestion.domain.GraphModels.GraphStatsDto;
import com.forensic.ingestion.domain.MerkleModels.MerkleStatusResponseDto;
import com.forensic.ingestion.service.AnomalyScoringClient;
import com.forensic.ingestion.service.GraphStorageService;
import com.forensic.ingestion.service.MerkleTreeService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/v1")
public class ForensicGraphController {

    private final GraphStorageService graphStorageService;
    private final MerkleTreeService merkleTreeService;
    private final AnomalyScoringClient anomalyScoringClient;

    public ForensicGraphController(
            GraphStorageService graphStorageService,
            MerkleTreeService merkleTreeService,
            AnomalyScoringClient anomalyScoringClient
    ) {
        this.graphStorageService = graphStorageService;
        this.merkleTreeService = merkleTreeService;
        this.anomalyScoringClient = anomalyScoringClient;
    }

    @GetMapping("/graph")
    public ResponseEntity<GraphSnapshotDto> getGraph(
            @RequestParam(defaultValue = "0.0") double minScore,
            @RequestParam(defaultValue = "false") boolean attackOnly,
            @RequestParam(defaultValue = "ALL") String source
    ) {
        MerkleStatusResponseDto merkle = merkleTreeService.getStatus();
        return ResponseEntity.ok(graphStorageService.buildSnapshot(
                minScore,
                attackOnly,
                source,
                merkle.getAnchoredRoot(),
                merkle.isIntegrityValid()
        ));
    }

    @GetMapping("/graph/stats")
    public ResponseEntity<GraphStatsDto> getStats() {
        MerkleStatusResponseDto merkle = merkleTreeService.getStatus();
        return ResponseEntity.ok(graphStorageService.buildStats(
                merkle.getAnchoredRoot(),
                merkle.isIntegrityValid()
        ));
    }

    @DeleteMapping("/graph")
    public ResponseEntity<Map<String, Object>> clearAll(@RequestParam(defaultValue = "true") boolean includeNeo4j) {
        graphStorageService.clearGraph(includeNeo4j);
        merkleTreeService.clear();
        return ResponseEntity.ok(Map.of("status", "CLEARED", "clearedNeo4j", includeNeo4j));
    }

    @GetMapping("/health")
    public ResponseEntity<Map<String, Object>> health() {
        return ResponseEntity.ok(Map.of(
                "backend", "UP",
                "neo4jConnected", graphStorageService.checkNeo4jConnectivity(),
                "mlServiceConnected", anomalyScoringClient.isMlServiceHealthy(),
                "totalEventsInGraph", graphStorageService.getAllEdges().size()
        ));
    }
}
