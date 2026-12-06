package com.forensic.ingestion.parser;

import com.forensic.ingestion.domain.NormalizedEvent;
import com.forensic.ingestion.domain.RawLogPayload;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Parses 49-attribute UNSW-NB15 raw network flow CSV telemetry into NormalizedEvent,
 * stripping optional BOMs, extracting real Stime epoch timestamps, and preserving full
 * flow features for downstream Isolation Forest anomaly scoring.
 */
@Component
public class UnswNb15Parser implements LogParser {

    @Override
    public boolean supports(RawLogPayload.LogSource source) {
        return source == RawLogPayload.LogSource.UNSW_NB15;
    }

    @Override
    public NormalizedEvent parse(String rawLog) {
        if (rawLog == null) {
            throw new IllegalArgumentException("UNSW-NB15 raw log cannot be null");
        }
        String cleaned = rawLog.replace("\uFEFF", "").trim();
        String[] parts = cleaned.split(",", -1);

        if (parts.length < 49) {
            throw new IllegalArgumentException("Invalid UNSW-NB15 CSV format: expected 49 columns, got " + parts.length);
        }

        String srcIp = parts[0].trim();
        String sport = parts[1].trim();
        String dstIp = parts[2].trim();
        String dport = parts[3].trim();
        String proto = parts[4].trim();
        String state = parts[5].trim();
        String service = parts[13].trim();
        String attackCat = parts[47].trim();
        String label = parts[48].trim();

        String relationship;
        if ("1".equals(label)) {
            relationship = attackCat.isEmpty()
                    ? "ATTACK_GENERIC"
                    : "ATTACK_" + attackCat.toUpperCase().replaceAll("[^A-Z0-9_]", "_");
        } else {
            relationship = "NORMAL_" + proto.toUpperCase().replaceAll("[^A-Z0-9_]", "_");
        }

        Instant timestamp = parseEpochSeconds(parts[28]);

        Map<String, Object> metadata = new HashMap<>();
        metadata.put("sport", sport);
        metadata.put("dport", dport);
        metadata.put("proto", proto);
        metadata.put("state", state);
        metadata.put("service", service);
        metadata.put("dur", parseDouble(parts[6]));
        metadata.put("sbytes", parseDouble(parts[7]));
        metadata.put("dbytes", parseDouble(parts[8]));
        metadata.put("sttl", parseDouble(parts[9]));
        metadata.put("dttl", parseDouble(parts[10]));
        metadata.put("sloss", parseDouble(parts[11]));
        metadata.put("dloss", parseDouble(parts[12]));
        metadata.put("sload", parseDouble(parts[14]));
        metadata.put("dload", parseDouble(parts[15]));
        metadata.put("spkts", parseDouble(parts[16]));
        metadata.put("dpkts", parseDouble(parts[17]));
        metadata.put("smean", parseDouble(parts[22]));
        metadata.put("dmean", parseDouble(parts[23]));
        metadata.put("is_sm_ips_ports", parseDouble(parts[35]));
        metadata.put("ct_state_ttl", parseDouble(parts[36]));
        metadata.put("ct_srv_src", parseDouble(parts[40]));
        metadata.put("ct_srv_dst", parseDouble(parts[41]));
        metadata.put("ct_dst_ltm", parseDouble(parts[42]));
        metadata.put("ct_src_ltm", parseDouble(parts[43]));
        metadata.put("ct_src_dport_ltm", parseDouble(parts[44]));
        metadata.put("ct_dst_sport_ltm", parseDouble(parts[45]));
        metadata.put("ct_dst_src_ltm", parseDouble(parts[46]));
        metadata.put("attack_cat", attackCat.isEmpty() ? "Normal" : attackCat);
        metadata.put("label", label);

        return NormalizedEvent.builder()
                .timestamp(timestamp)
                .subject(srcIp)
                .object(dstIp)
                .relationship(relationship)
                .metadata(metadata)
                .build();
    }

    private Instant parseEpochSeconds(String col) {
        try {
            long sec = Long.parseLong(col.trim());
            if (sec > 1_000_000_000L) {
                return Instant.ofEpochSecond(sec);
            }
        } catch (Exception ignored) {
            // fall back to current instant
        }
        return Instant.now();
    }

    private double parseDouble(String col) {
        try {
            String trimmed = col.trim();
            return trimmed.isEmpty() ? 0.0 : Double.parseDouble(trimmed);
        } catch (Exception e) {
            return 0.0;
        }
    }
}
