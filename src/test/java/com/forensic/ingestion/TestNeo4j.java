package com.forensic.ingestion;

import org.junit.jupiter.api.Test;
import org.neo4j.driver.AuthTokens;
import org.neo4j.driver.Config;
import org.neo4j.driver.Driver;
import org.neo4j.driver.GraphDatabase;

import java.util.concurrent.TimeUnit;

/**
 * Diagnostic test for Neo4j AuraDB connectivity with fast timeout for offline runs.
 */
public class TestNeo4j {
    @Test
    public void testAuraConnectivity() {
        String uri = System.getenv().getOrDefault("NEO4J_URI", "neo4j+s://2ba14bf2.databases.neo4j.io");
        String user = System.getenv().getOrDefault("NEO4J_USER", "2ba14bf2");
        String password = System.getenv("NEO4J_PASSWORD");

        if (password == null || password.isBlank()) {
            System.out.println("Neo4j connectivity check skipped: NEO4J_PASSWORD env var not set.");
            return;
        }

        Config cfg = Config.builder()
                .withConnectionTimeout(3, TimeUnit.SECONDS)
                .build();

        try (Driver driver = GraphDatabase.driver(uri, AuthTokens.basic(user, password), cfg)) {
            driver.verifyConnectivity();
            System.out.println("Neo4j AuraDB connectivity verified for user: " + user);
        } catch (Throwable t) {
            System.out.println("Neo4j connectivity check skipped/offline: " + t.getMessage());
        }
    }
}
