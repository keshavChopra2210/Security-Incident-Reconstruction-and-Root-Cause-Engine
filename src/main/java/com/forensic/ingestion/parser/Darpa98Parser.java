package com.forensic.ingestion.parser;

import com.forensic.ingestion.domain.NormalizedEvent;
import com.forensic.ingestion.domain.RawLogPayload.LogSource;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Map;

/**
 * Parses DARPA 1998 Intrusion Detection Evaluation (MIT Lincoln Lab tcpdump.list)
 * 11-column connection records:
 *   id date start_time duration service sport dport src_ip dst_ip attack_flag attack_name
 * Example:
 *   3 07/31/1998 08:31:12 00:00:00 telnet 1030 23 192.168.001.030 172.016.114.050 1 neptune
 */
@Component
public class Darpa98Parser implements LogParser {

    private static final DateTimeFormatter DARPA_DT = DateTimeFormatter.ofPattern("MM/dd/yyyy HH:mm:ss");

    @Override
    public boolean supports(LogSource source) {
        return source == LogSource.DARPA_98;
    }

    @Override
    public NormalizedEvent parse(String rawLog) {
        if (rawLog == null || rawLog.isBlank()) {
            throw new IllegalArgumentException("DARPA-98 raw log cannot be empty");
        }
        String[] parts = rawLog.trim().split("\\s+");
        if (parts.length < 10) {
            throw new IllegalArgumentException("Invalid DARPA-98 list format: expected >= 10 whitespace columns, got " + parts.length);
        }

        String recordId = parts[0];
        String dateStr = parts[1];
        String timeStr = parts[2];
        String durationStr = parts[3];
        String service = parts[4];
        String sport = parts[5];
        String dport = parts[6];
        String srcIp = normalizeIp(parts[7]);
        String dstIp = normalizeIp(parts[8]);
        String attackFlag = parts[9].trim();
        String attackName = parts.length > 10 ? parts[10].trim() : "-";

        Instant timestamp = parseDateTime(dateStr, timeStr);
        double durationSec = parseDurationSeconds(durationStr);

        boolean isAttack = "1".equals(attackFlag) || (!"-".equals(attackName) && !attackName.isEmpty());
        String relationship;
        if (isAttack) {
            String cat = ("-".equals(attackName) || attackName.isEmpty()) ? "GENERIC" : attackName;
            relationship = "ATTACK_" + cat.toUpperCase().replaceAll("[^A-Z0-9_]", "_");
        } else {
            relationship = "NORMAL_" + service.toUpperCase().replaceAll("[^A-Z0-9_]", "_");
        }

        Map<String, Object> metadata = new HashMap<>();
        metadata.put("recordId", recordId);
        metadata.put("service", service);
        metadata.put("sport", sport);
        metadata.put("dport", dport);
        metadata.put("dur", durationSec);
        metadata.put("duration", durationStr);
        metadata.put("attack_cat", isAttack ? attackName : "Normal");
        metadata.put("label", isAttack ? "1" : "0");
        metadata.put("raw", rawLog);

        return NormalizedEvent.builder()
                .timestamp(timestamp)
                .subject(srcIp)
                .object(dstIp)
                .relationship(relationship)
                .metadata(metadata)
                .build();
    }

    private static String normalizeIp(String paddedIp) {
        String[] octets = paddedIp.trim().split("\\.");
        if (octets.length != 4) return paddedIp.trim();
        try {
            return Integer.parseInt(octets[0]) + "."
                    + Integer.parseInt(octets[1]) + "."
                    + Integer.parseInt(octets[2]) + "."
                    + Integer.parseInt(octets[3]);
        } catch (NumberFormatException e) {
            return paddedIp.trim();
        }
    }

    private static Instant parseDateTime(String dateStr, String timeStr) {
        try {
            LocalDateTime ldt = LocalDateTime.parse(dateStr.trim() + " " + timeStr.trim(), DARPA_DT);
            return ldt.toInstant(ZoneOffset.UTC);
        } catch (Exception ignored) {
            return Instant.now();
        }
    }

    private static double parseDurationSeconds(String hms) {
        String[] p = hms.trim().split(":");
        if (p.length != 3) return 0.0;
        try {
            return Integer.parseInt(p[0]) * 3600.0 + Integer.parseInt(p[1]) * 60.0 + Integer.parseInt(p[2]);
        } catch (Exception e) {
            return 0.0;
        }
    }
}
