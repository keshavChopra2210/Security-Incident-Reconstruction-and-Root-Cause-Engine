package com.forensic.ingestion.service;

import com.forensic.ingestion.domain.IngestionResponse;
import com.forensic.ingestion.domain.NormalizedEvent;
import com.forensic.ingestion.domain.RawLogPayload;
import com.forensic.ingestion.parser.LogParser;
import com.forensic.ingestion.service.AnomalyScoringClient.ScoringResult;
import com.forensic.ingestion.service.MitreAttackMapper.MitreTag;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * Orchestrates the complete ingestion pipeline:
 * 1. Polymorphic Parser -> NormalizedEvent
 * 2. SHA-256 Binary Merkle Tree append -> leafHash + merkleRoot
 * 3. Topological feature extraction + Python Isolation Forest scoring -> anomalyScore
 * 4. MITRE ATT&CK classification -> tactic & technique
 * 5. Neo4j + synchronized graph store persistence
 */
@Service
public class ForensicPipelineService {

    private final List<LogParser> parsers;
    private final MerkleTreeService merkleTreeService;
    private final GraphStorageService graphStorageService;
    private final AnomalyScoringClient anomalyScoringClient;
    private final MitreAttackMapper mitreAttackMapper;

    public ForensicPipelineService(
            List<LogParser> parsers,
            MerkleTreeService merkleTreeService,
            GraphStorageService graphStorageService,
            AnomalyScoringClient anomalyScoringClient,
            MitreAttackMapper mitreAttackMapper
    ) {
        this.parsers = parsers;
        this.merkleTreeService = merkleTreeService;
        this.graphStorageService = graphStorageService;
        this.anomalyScoringClient = anomalyScoringClient;
        this.mitreAttackMapper = mitreAttackMapper;
    }

    public IngestionResponse process(RawLogPayload payload) {
        if (payload == null || payload.getSource() == null) {
            throw new IllegalArgumentException("Payload and log source must be provided");
        }

        LogParser parser = parsers.stream()
                .filter(p -> p.supports(payload.getSource()))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unsupported log source: " + payload.getSource()));

        NormalizedEvent event = parser.parse(payload.getRawLog());

        String leafHash = merkleTreeService.appendEvent(event);
        int leafIndex = merkleTreeService.getLastLeafIndex();
        String rootHash = merkleTreeService.getRootHash();

        int inDeg = Math.max(1, graphStorageService.countInDegree(event.getSubject()) + 1);
        int outDeg = Math.max(1, graphStorageService.countOutDegree(event.getSubject()) + 1);
        double procRarity = graphStorageService.computeEntityRarity(event.getSubject());
        double portRarity = graphStorageService.computePortOrRelRarity(event.getRelationship(), event.getMetadata());

        ScoringResult scoring = anomalyScoringClient.scoreEvent(
                payload.getSource(),
                event,
                inDeg,
                outDeg,
                procRarity,
                portRarity,
                outDeg
        );

        MitreTag mitre = mitreAttackMapper.classify(event);

        boolean neo4jOk = graphStorageService.saveEvent(
                event,
                leafHash,
                leafIndex,
                scoring.anomalyScore(),
                scoring.severity(),
                mitre.tactic(),
                mitre.technique(),
                payload.getSource()
        );

        return IngestionResponse.builder()
                .normalizedEvent(event)
                .eventHash(leafHash)
                .merkleRoot(rootHash)
                .leafIndex(leafIndex)
                .anomalyScore(scoring.anomalyScore())
                .severity(scoring.severity())
                .mitreTactic(mitre.tactic())
                .mitreTechnique(mitre.technique())
                .scoringEngine(scoring.scoringEngine())
                .neo4jPersisted(neo4jOk)
                .build();
    }

    public List<IngestionResponse> processBatch(List<RawLogPayload> payloads) {
        return payloads.stream().map(this::process).toList();
    }
}
