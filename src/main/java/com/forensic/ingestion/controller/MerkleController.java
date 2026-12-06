package com.forensic.ingestion.controller;

import com.forensic.ingestion.domain.MerkleModels.MerkleProofResponseDto;
import com.forensic.ingestion.domain.MerkleModels.MerkleStatusResponseDto;
import com.forensic.ingestion.service.MerkleTreeService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/merkle")
public class MerkleController {

    private final MerkleTreeService merkleTreeService;

    public MerkleController(MerkleTreeService merkleTreeService) {
        this.merkleTreeService = merkleTreeService;
    }

    @GetMapping("/status")
    public ResponseEntity<MerkleStatusResponseDto> getStatus() {
        return ResponseEntity.ok(merkleTreeService.getStatus());
    }

    @GetMapping("/proof/{leafIndex}")
    public ResponseEntity<MerkleProofResponseDto> getProof(@PathVariable int leafIndex) {
        return ResponseEntity.ok(merkleTreeService.getAuditProof(leafIndex));
    }

    @PostMapping("/verify")
    public ResponseEntity<MerkleStatusResponseDto> verifyTree() {
        return ResponseEntity.ok(merkleTreeService.getStatus());
    }

    @PostMapping("/simulate-tamper")
    public ResponseEntity<MerkleStatusResponseDto> simulateTamper(@RequestBody(required = false) Map<String, Object> body) {
        Integer leafIndex = null;
        String tamperedSubject = null;
        if (body != null) {
            if (body.get("leafIndex") instanceof Number n) {
                leafIndex = n.intValue();
            }
            if (body.get("tamperedSubject") != null) {
                tamperedSubject = body.get("tamperedSubject").toString();
            }
        }
        return ResponseEntity.ok(merkleTreeService.simulateTamper(leafIndex, tamperedSubject));
    }

    @PostMapping("/restore")
    public ResponseEntity<MerkleStatusResponseDto> restoreIntegrity() {
        return ResponseEntity.ok(merkleTreeService.restoreIntegrity());
    }
}
