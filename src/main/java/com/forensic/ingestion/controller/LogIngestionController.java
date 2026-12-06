package com.forensic.ingestion.controller;

import com.forensic.ingestion.domain.IngestionResponse;
import com.forensic.ingestion.domain.RawLogPayload;
import com.forensic.ingestion.service.ForensicPipelineService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/logs")
public class LogIngestionController {

    private final ForensicPipelineService pipelineService;

    public LogIngestionController(ForensicPipelineService pipelineService) {
        this.pipelineService = pipelineService;
    }

    @PostMapping("/ingest")
    public ResponseEntity<IngestionResponse> ingestLog(@RequestBody RawLogPayload payload) {
        return ResponseEntity.ok(pipelineService.process(payload));
    }

    @PostMapping("/ingest/batch")
    public ResponseEntity<List<IngestionResponse>> ingestBatch(@RequestBody List<RawLogPayload> payloads) {
        return ResponseEntity.ok(pipelineService.processBatch(payloads));
    }
}
