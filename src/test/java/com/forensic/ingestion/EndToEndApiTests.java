package com.forensic.ingestion;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@TestPropertySource(properties = {
        "spring.neo4j.uri=bolt://127.0.0.1:7687",
        "forensic.neo4j.enabled=false",
        "forensic.ml.enabled=false"
})
class EndToEndApiTests {

    @Autowired
    private WebApplicationContext wac;

    private MockMvc mockMvc;

    @BeforeEach
    void setup() {
        this.mockMvc = MockMvcBuilders.webAppContextSetup(wac).build();
    }

    @Test
    void fullPipelineIngestionReplayAnalysisAndMerkleFlow() throws Exception {
        // 1. Replay built-in multi-stage APT + UNSW scenario
        mockMvc.perform(post("/api/v1/demo/replay-apt?reset=true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scenario").value("APT_MULTI_STAGE_PLUS_UNSW"))
                .andExpect(jsonPath("$.ingestedCount", greaterThanOrEqualTo(12)))
                .andExpect(jsonPath("$.merkleRoot", notNullValue()));

        // 2. Verify graph snapshot endpoint returns nodes and scored edges
        mockMvc.perform(get("/api/v1/graph"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalEvents", greaterThanOrEqualTo(12)))
                .andExpect(jsonPath("$.anomalousEvents", greaterThanOrEqualTo(5)))
                .andExpect(jsonPath("$.nodes", not(empty())))
                .andExpect(jsonPath("$.edges", not(empty())));

        // 3. Verify backward DFS root cause traces back to Patient Zero 185.220.101.4
        mockMvc.perform(get("/api/v1/analysis/root-cause")
                        .param("targetNode", "198.51.100.77"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.temporalConstraintsVerified").value(true))
                .andExpect(jsonPath("$.rankedRootCauses[0].patientZero").value("185.220.101.4"))
                .andExpect(jsonPath("$.copilotBriefing.title", containsString("185.220.101.4")));

        // 4. Verify Merkle tree integrity + tamper simulation + restoration
        mockMvc.perform(get("/api/v1/merkle/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.integrityValid").value(true));

        mockMvc.perform(post("/api/v1/merkle/simulate-tamper")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"leafIndex\":0,\"tamperedSubject\":\"FAKE_HOST\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.integrityValid").value(false))
                .andExpect(jsonPath("$.tamperedLeafIndex").value(0));

        mockMvc.perform(post("/api/v1/merkle/restore"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.integrityValid").value(true));
    }
}
