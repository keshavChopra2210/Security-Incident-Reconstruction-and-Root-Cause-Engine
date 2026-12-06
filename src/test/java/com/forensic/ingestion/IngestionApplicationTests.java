package com.forensic.ingestion;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;

@SpringBootTest
@TestPropertySource(properties = {
        "spring.neo4j.uri=bolt://127.0.0.1:7687",
        "forensic.neo4j.enabled=false",
        "forensic.ml.enabled=false"
})
class IngestionApplicationTests {

    @Test
    void contextLoads() {
    }
}
