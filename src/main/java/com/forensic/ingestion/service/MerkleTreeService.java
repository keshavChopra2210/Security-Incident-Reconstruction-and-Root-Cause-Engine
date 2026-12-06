package com.forensic.ingestion.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.forensic.ingestion.domain.MerkleModels.MerkleEntryDto;
import com.forensic.ingestion.domain.MerkleModels.MerkleProofResponseDto;
import com.forensic.ingestion.domain.MerkleModels.MerkleProofStepDto;
import com.forensic.ingestion.domain.MerkleModels.MerkleStatusResponseDto;
import com.forensic.ingestion.domain.NormalizedEvent;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Cryptographic SHA-256 Binary Merkle Tree Ledger.
 * Anchors every normalized event to guarantee tamper-evidence, supports
 * O(log N) Merkle inclusion proofs, and detects retroactive payload tampering.
 */
@Service
public class MerkleTreeService {

    private static class LedgerRecord {
        final int index;
        final Instant timestamp;
        final String subject;
        final String relationship;
        final String object;
        final String canonicalJson;
        final String originalHash;
        String activeJson;

        LedgerRecord(int index, NormalizedEvent event, String canonicalJson, String originalHash) {
            this.index = index;
            this.timestamp = event.getTimestamp();
            this.subject = event.getSubject();
            this.relationship = event.getRelationship();
            this.object = event.getObject();
            this.canonicalJson = canonicalJson;
            this.originalHash = originalHash;
            this.activeJson = canonicalJson;
        }
    }

    private final List<String> leaves = new ArrayList<>();
    private final List<LedgerRecord> records = new ArrayList<>();
    private final ObjectMapper objectMapper;
    private String anchoredRoot;

    public MerkleTreeService(ObjectMapper objectMapper) throws NoSuchAlgorithmException {
        this.objectMapper = objectMapper;
        MessageDigest.getInstance("SHA-256");
    }

    public synchronized String appendEvent(NormalizedEvent event) {
        try {
            String json = objectMapper.writeValueAsString(event);
            String hash = hash(json);
            int idx = leaves.size();
            leaves.add(hash);
            records.add(new LedgerRecord(idx, event, json, hash));
            anchoredRoot = computeRoot(new ArrayList<>(leaves));
            return hash;
        } catch (Exception e) {
            throw new RuntimeException("Failed to hash event", e);
        }
    }

    public synchronized int getLastLeafIndex() {
        return leaves.size() - 1;
    }

    public synchronized int getLeafCount() {
        return leaves.size();
    }

    public synchronized String getRootHash() {
        if (leaves.isEmpty()) {
            return null;
        }
        return computeRoot(new ArrayList<>(leaves));
    }

    public synchronized MerkleStatusResponseDto getStatus() {
        if (records.isEmpty()) {
            return MerkleStatusResponseDto.builder()
                    .anchoredRoot(null)
                    .currentComputedRoot(null)
                    .totalLeaves(0)
                    .integrityValid(true)
                    .tamperedLeafIndex(null)
                    .statusMessage("Ledger empty — ingest telemetry events to initialize Merkle root.")
                    .recentEntries(List.of())
                    .build();
        }

        List<String> recomputedLeaves = new ArrayList<>(records.size());
        Integer tamperedIdx = null;
        List<MerkleEntryDto> allEntries = new ArrayList<>(records.size());

        for (LedgerRecord r : records) {
            String recomputed = hash(r.activeJson);
            recomputedLeaves.add(recomputed);
            boolean entryValid = r.originalHash.equals(recomputed);
            if (!entryValid && tamperedIdx == null) {
                tamperedIdx = r.index;
            }
            allEntries.add(MerkleEntryDto.builder()
                    .index(r.index)
                    .timestamp(r.timestamp)
                    .subject(r.subject)
                    .relationship(r.relationship)
                    .object(r.object)
                    .leafHash(r.originalHash)
                    .recomputedHash(recomputed)
                    .valid(entryValid)
                    .canonicalJson(r.activeJson)
                    .build());
        }

        String recomputedRoot = computeRoot(recomputedLeaves);
        boolean valid = tamperedIdx == null && anchoredRoot != null && anchoredRoot.equals(recomputedRoot);

        int from = Math.max(0, allEntries.size() - 25);
        List<MerkleEntryDto> recent = new ArrayList<>(allEntries.subList(from, allEntries.size()));
        Collections.reverse(recent);

        String message = valid
                ? "Cryptographic verification passed: All " + records.size() + " event leaves match anchored SHA-256 Merkle root."
                : "TAMPER DETECTED at leaf #" + tamperedIdx + ": Recomputed root (" + shortHash(recomputedRoot)
                + ") diverges from anchored root (" + shortHash(anchoredRoot) + ").";

        return MerkleStatusResponseDto.builder()
                .anchoredRoot(anchoredRoot)
                .currentComputedRoot(recomputedRoot)
                .totalLeaves(records.size())
                .integrityValid(valid)
                .tamperedLeafIndex(tamperedIdx)
                .statusMessage(message)
                .recentEntries(recent)
                .build();
    }

    public synchronized MerkleProofResponseDto getAuditProof(int leafIndex) {
        if (leafIndex < 0 || leafIndex >= records.size()) {
            throw new IllegalArgumentException("Leaf index out of range: " + leafIndex);
        }

        List<String> level = new ArrayList<>(records.size());
        for (LedgerRecord r : records) {
            level.add(hash(r.activeJson));
        }

        String targetHash = level.get(leafIndex);
        List<MerkleProofStepDto> auditPath = new ArrayList<>();
        int idx = leafIndex;

        while (level.size() > 1) {
            List<String> nextLevel = new ArrayList<>();
            for (int i = 0; i < level.size(); i += 2) {
                String left = level.get(i);
                String right = (i + 1 < level.size()) ? level.get(i + 1) : left;
                if (i == idx) {
                    auditPath.add(MerkleProofStepDto.builder().siblingHash(right).position("RIGHT").build());
                    idx = nextLevel.size();
                } else if (i + 1 == idx) {
                    auditPath.add(MerkleProofStepDto.builder().siblingHash(left).position("LEFT").build());
                    idx = nextLevel.size();
                }
                nextLevel.add(hash(left + right));
            }
            level = nextLevel;
        }

        String recomputedRoot = level.get(0);
        boolean verified = verifyAuditProof(records.get(leafIndex).originalHash, anchoredRoot, auditPath);

        return MerkleProofResponseDto.builder()
                .leafIndex(leafIndex)
                .leafHash(targetHash)
                .anchoredRoot(anchoredRoot)
                .recomputedRoot(recomputedRoot)
                .verified(verified)
                .auditPath(auditPath)
                .build();
    }

    public boolean verifyAuditProof(String leafHash, String expectedRoot, List<MerkleProofStepDto> proof) {
        if (leafHash == null || expectedRoot == null) {
            return false;
        }
        String current = leafHash;
        for (MerkleProofStepDto step : proof) {
            if ("LEFT".equals(step.getPosition())) {
                current = hash(step.getSiblingHash() + current);
            } else {
                current = hash(current + step.getSiblingHash());
            }
        }
        return expectedRoot.equals(current);
    }

    public synchronized MerkleStatusResponseDto simulateTamper(Integer leafIndex, String tamperedSubject) {
        if (records.isEmpty()) {
            throw new IllegalStateException("Cannot simulate tamper on an empty ledger.");
        }
        int idx = (leafIndex == null || leafIndex < 0 || leafIndex >= records.size())
                ? records.size() - 1
                : leafIndex;
        LedgerRecord target = records.get(idx);
        String replacement = (tamperedSubject == null || tamperedSubject.isBlank())
                ? "TAMPERED_BENIGN_PROCESS"
                : tamperedSubject.trim();
        target.activeJson = target.canonicalJson.replace(target.subject, replacement);
        if (target.activeJson.equals(target.canonicalJson)) {
            target.activeJson = target.canonicalJson + "/*TAMPERED*/";
        }
        return getStatus();
    }

    public synchronized MerkleStatusResponseDto restoreIntegrity() {
        for (LedgerRecord r : records) {
            r.activeJson = r.canonicalJson;
        }
        return getStatus();
    }

    public synchronized void clear() {
        leaves.clear();
        records.clear();
        anchoredRoot = null;
    }

    private String computeRoot(List<String> currentLevel) {
        if (currentLevel.size() == 1) {
            return currentLevel.get(0);
        }

        List<String> nextLevel = new ArrayList<>();
        for (int i = 0; i < currentLevel.size(); i += 2) {
            String left = currentLevel.get(i);
            String right = (i + 1 < currentLevel.size()) ? currentLevel.get(i + 1) : left;
            nextLevel.add(hash(left + right));
        }

        return computeRoot(nextLevel);
    }

    private String hash(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] encodedHash = md.digest(input.getBytes(StandardCharsets.UTF_8));
            return bytesToHex(encodedHash);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 unavailable", e);
        }
    }

    private String bytesToHex(byte[] hash) {
        StringBuilder hexString = new StringBuilder(2 * hash.length);
        for (byte b : hash) {
            String hex = Integer.toHexString(0xff & b);
            if (hex.length() == 1) {
                hexString.append('0');
            }
            hexString.append(hex);
        }
        return hexString.toString();
    }

    private static String shortHash(String h) {
        return (h == null || h.length() < 12) ? String.valueOf(h) : h.substring(0, 12) + "...";
    }
}
