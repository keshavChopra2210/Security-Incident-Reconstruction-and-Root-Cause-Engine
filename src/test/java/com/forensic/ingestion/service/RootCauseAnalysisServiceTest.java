package com.forensic.ingestion.service;

import com.forensic.ingestion.domain.AnalysisModels.IncidentAnalysisResponse;
import com.forensic.ingestion.domain.AnalysisModels.RootCauseCandidateDto;
import com.forensic.ingestion.domain.NormalizedEvent;
import com.forensic.ingestion.domain.RawLogPayload.LogSource;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class RootCauseAnalysisServiceTest {

    @Test
    void testBackwardDfsEnforcesTemporalConstraintsAndPrunesBenignNoise() {
        GraphStorageService storage = new GraphStorageService(null, false);
        RootCauseAnalysisService analysis = new RootCauseAnalysisService(storage, 3600L, 0.55);

        Instant t0 = Instant.parse("2026-10-15T10:00:00Z");

        // Benign noise pointing into victim target (should be pruned because anomalyScore < 0.55)
        storage.saveEvent(
                ev(t0.plusSeconds(10), "59.166.0.1", "NORMAL_UDP", "149.171.126.16"),
                "h0", 0, 0.12, "NORMAL", "Benign Baseline", "Normal Telemetry", LogSource.UNSW_NB15
        );

        // Anachronistic edge: happens AFTER child edge (must NOT be accepted as causal parent)
        storage.saveEvent(
                ev(t0.plusSeconds(500), "future-host", "ATTACK_EXPLOITS", "outlook.exe"),
                "h-future", 1, 0.92, "CRITICAL", "TA0001 Initial Access", "T1190", LogSource.UNSW_NB15
        );

        // Expired temporal edge: occurred > deltaT (3600s) before child edge (must be ignored)
        storage.saveEvent(
                ev(t0.minusSeconds(7200), "old-scanner", "ATTACK_RECONNAISSANCE", "outlook.exe"),
                "h-old", 2, 0.85, "CRITICAL", "TA0043 Reconnaissance", "T1595", LogSource.UNSW_NB15
        );

        // Valid causal intrusion chain: 185.220.101.4 -> outlook.exe -> powershell.exe -> 149.171.126.16
        storage.saveEvent(
                ev(t0.plusSeconds(20), "185.220.101.4", "ATTACK_EXPLOITS", "outlook.exe"),
                "h1", 3, 0.91, "CRITICAL", "TA0001 Initial Access", "T1566", LogSource.UNSW_NB15
        );
        storage.saveEvent(
                ev(t0.plusSeconds(60), "outlook.exe", "EXECUTED", "powershell.exe"),
                "h2", 4, 0.84, "CRITICAL", "TA0002 Execution", "T1059", LogSource.SYSMON
        );
        storage.saveEvent(
                ev(t0.plusSeconds(120), "powershell.exe", "LATERAL_MOVEMENT", "149.171.126.16"),
                "h3", 5, 0.94, "CRITICAL", "TA0008 Lateral Movement", "T1021", LogSource.SYSMON
        );

        IncidentAnalysisResponse resp = analysis.traceRootCause("149.171.126.16", 0.55, 3600L);
        assertTrue(resp.isTemporalConstraintsVerified());
        assertEquals(1, resp.getPrunedBenignEdgesCount());
        assertFalse(resp.getRankedRootCauses().isEmpty());

        RootCauseCandidateDto top = resp.getRankedRootCauses().get(0);
        assertEquals("185.220.101.4", top.getPatientZero());
        assertEquals(3, top.getHopCount());
        assertTrue(top.getConfidence() > 0.80);
        assertNotNull(resp.getCopilotBriefing());
        assertTrue(resp.getCopilotBriefing().getTitle().contains("185.220.101.4"));
    }

    private static NormalizedEvent ev(Instant ts, String sub, String rel, String obj) {
        return NormalizedEvent.builder()
                .timestamp(ts)
                .subject(sub)
                .relationship(rel)
                .object(obj)
                .metadata(Map.of())
                .build();
    }
}
