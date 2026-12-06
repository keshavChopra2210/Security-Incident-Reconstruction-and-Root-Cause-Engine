package com.forensic.ingestion.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.forensic.ingestion.domain.NormalizedEvent;
import com.forensic.ingestion.domain.RawLogPayload.LogSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.util.HashMap;
import java.util.Map;

/**
 * Integrates Spring Boot ingestion with the Python Scikit-Learn Isolation Forest
 * microservice (Phase 3), with deterministic topological fallback when offline.
 */
@Service
public class AnomalyScoringClient {

    public record ScoringResult(double anomalyScore, String severity, String scoringEngine) {}

    private final RestClient restClient;
    private final ObjectMapper objectMapper;
    private final String mlBaseUrl;
    private final boolean mlEnabled;

    public AnomalyScoringClient(
            RestClient mlRestClient,
            ObjectMapper objectMapper,
            @Value("${forensic.ml.base-url:http://127.0.0.1:8000}") String mlBaseUrl,
            @Value("${forensic.ml.enabled:true}") boolean mlEnabled
    ) {
        this.restClient = mlRestClient;
        this.objectMapper = objectMapper;
        this.mlBaseUrl = mlBaseUrl;
        this.mlEnabled = mlEnabled;
    }

    public ScoringResult scoreEvent(
            LogSource source,
            NormalizedEvent event,
            int inDegree,
            int outDegree,
            double processRarity,
            double portRarity,
            double temporalBurst
    ) {
        if (mlEnabled) {
            try {
                Map<String, Object> topo = new HashMap<>();
                topo.put("in_degree", Math.max(1, inDegree));
                topo.put("out_degree", Math.max(1, outDegree));
                topo.put("process_rarity", processRarity);
                topo.put("port_rarity", portRarity);
                topo.put("temporal_burst", Math.max(1.0, temporalBurst));
                topo.put("bytes", extractNumeric(event.getMetadata(), "sbytes",
                        extractNumeric(event.getMetadata(), "size_bytes", 0.0)));

                Map<String, Object> body = new HashMap<>();
                body.put("source", source != null ? source.name() : "UNKNOWN");
                body.put("subject", event.getSubject());
                body.put("relationship", event.getRelationship());
                body.put("object", event.getObject());
                body.put("metadata", event.getMetadata() != null ? event.getMetadata() : Map.of());
                body.put("topological", topo);

                String rawJson = restClient.post()
                        .uri(mlBaseUrl + "/score")
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(objectMapper.writeValueAsString(body))
                        .retrieve()
                        .body(String.class);

                if (rawJson != null && !rawJson.isBlank()) {
                    JsonNode resp = objectMapper.readTree(rawJson);
                    if (resp.has("anomalyScore")) {
                        double score = resp.get("anomalyScore").asDouble();
                        String severity = resp.path("severity").asText(toSeverity(score));
                        String modelUsed = resp.path("modelUsed").asText("ISOLATION_FOREST");
                        return new ScoringResult(round4(score), severity, modelUsed);
                    }
                }
            } catch (Exception ignored) {
                // Graceful fallback when Python ML service is unavailable
            }
        }
        return fallbackScore(event, processRarity, portRarity);
    }

    public boolean isMlServiceHealthy() {
        if (!mlEnabled) {
            return false;
        }
        try {
            String rawJson = restClient.get()
                    .uri(mlBaseUrl + "/health")
                    .retrieve()
                    .body(String.class);
            if (rawJson == null || rawJson.isBlank()) return false;
            JsonNode resp = objectMapper.readTree(rawJson);
            return "UP".equalsIgnoreCase(resp.path("status").asText());
        } catch (Exception e) {
            return false;
        }
    }

    public String fetchRawEvaluationMetricsJson() {
        if (!mlEnabled) {
            return null;
        }
        try {
            return restClient.get()
                    .uri(mlBaseUrl + "/metrics")
                    .retrieve()
                    .body(String.class);
        } catch (Exception e) {
            return null;
        }
    }

    private ScoringResult fallbackScore(NormalizedEvent event, double processRarity, double portRarity) {
        String rel = event.getRelationship() == null ? "" : event.getRelationship().toUpperCase();
        String blob = (event.getSubject() + " " + rel + " " + event.getObject() + " " + event.getMetadata()).toLowerCase();

        double base = 0.14 + 0.25 * processRarity + 0.22 * portRarity;
        double bytes = extractNumeric(event.getMetadata(), "sbytes",
                extractNumeric(event.getMetadata(), "size_bytes", 0.0));

        if (rel.startsWith("ATTACK_")) {
            base = Math.max(base, 0.88);
        } else if (blob.contains("mimikatz") || blob.contains("lsass") || blob.contains("/etc/shadow")
                || blob.contains("encodedcommand") || blob.contains("4444") || blob.contains("exfil")) {
            base = Math.max(base, 0.90);
        } else if (rel.equals("INJECTED_INTO") || (rel.equals("CREATED_FILE") && blob.contains(".exe"))
                || (rel.equals("EVENT_WRITE") && (blob.contains("dump") || blob.contains(".zip") || bytes > 5_000_000))) {
            base = Math.max(base, 0.84);
        } else if (rel.equals("CONNECTED_TO") && (blob.contains("185.220.") || blob.contains("175.45.")
                || blob.contains("198.51.100.") || blob.contains("445"))) {
            base = Math.max(base, 0.85);
        } else if (rel.equals("EXECUTED") && (blob.contains("powershell") || blob.contains("curl")
                || blob.contains("outlook") || blob.contains("macro"))) {
            base = Math.max(base, 0.74);
        } else if (rel.startsWith("NORMAL_")) {
            base = Math.min(base, 0.28);
        }

        double score = round4(Math.min(1.0, Math.max(0.0, base)));
        return new ScoringResult(score, toSeverity(score), "TOPOLOGICAL_FALLBACK");
    }

    public static String toSeverity(double score) {
        if (score >= 0.82) return "CRITICAL";
        if (score >= 0.65) return "HIGH";
        if (score >= 0.45) return "MEDIUM";
        if (score >= 0.25) return "LOW";
        return "NORMAL";
    }

    private static double extractNumeric(Map<String, Object> meta, String key, double def) {
        if (meta == null || !meta.containsKey(key) || meta.get(key) == null) return def;
        try {
            return Double.parseDouble(meta.get(key).toString());
        } catch (Exception e) {
            return def;
        }
    }

    private static double round4(double v) {
        return Math.round(v * 10000.0) / 10000.0;
    }
}
