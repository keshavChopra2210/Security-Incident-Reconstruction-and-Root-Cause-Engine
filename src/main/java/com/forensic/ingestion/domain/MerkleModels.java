package com.forensic.ingestion.domain;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.List;

public class MerkleModels {

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class MerkleEntryDto {
        private int index;
        private Instant timestamp;
        private String subject;
        private String relationship;
        private String object;
        private String leafHash;
        private String recomputedHash;
        private boolean valid;
        private String canonicalJson;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class MerkleProofStepDto {
        private String siblingHash;
        private String position; // LEFT or RIGHT
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class MerkleProofResponseDto {
        private int leafIndex;
        private String leafHash;
        private String anchoredRoot;
        private String recomputedRoot;
        private boolean verified;
        private List<MerkleProofStepDto> auditPath;
    }

    @Data
    @Builder
    @NoArgsConstructor
    @AllArgsConstructor
    public static class MerkleStatusResponseDto {
        private String anchoredRoot;
        private String currentComputedRoot;
        private int totalLeaves;
        private boolean integrityValid;
        private Integer tamperedLeafIndex;
        private String statusMessage;
        private List<MerkleEntryDto> recentEntries;
    }
}
