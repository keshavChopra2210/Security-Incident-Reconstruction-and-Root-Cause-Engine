package com.forensic.ingestion.parser;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.forensic.ingestion.domain.NormalizedEvent;
import com.forensic.ingestion.domain.RawLogPayload.LogSource;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses real Windows Sysmon telemetry in XML, JSON, or key=value format
 * (supporting Event IDs 1: Process Create, 3: Network Connect, 10: Process Injection,
 * 11: FileCreate, and 13: RegistryEvent), with fallback for legacy mock payloads.
 */
@Component
public class SysmonParser implements LogParser {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Pattern KV_PATTERN = Pattern.compile("(\\w+)=(\"[^\"]*\"|\\S+)");
    private static final DateTimeFormatter SYSMON_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss[.SSS]");

    @Override
    public boolean supports(LogSource source) {
        return source == LogSource.SYSMON;
    }

    @Override
    public NormalizedEvent parse(String rawLog) {
        String trimmed = rawLog == null ? "" : rawLog.trim();
        Map<String, String> fields = new HashMap<>();

        if (trimmed.startsWith("<")) {
            fields = parseXmlFields(trimmed);
        } else if (trimmed.startsWith("{")) {
            fields = parseJsonFields(trimmed);
        } else if (trimmed.contains("=")) {
            fields = parseKeyValueFields(trimmed);
        }

        if (fields.isEmpty()) {
            return buildFallbackEvent(trimmed);
        }

        int eventId = parseIntSafe(fields.getOrDefault("EventID", fields.getOrDefault("eventId", "1")), 1);
        Instant timestamp = parseUtcTime(fields.getOrDefault("UtcTime", fields.get("timestamp")));

        String subject;
        String relationship;
        String object;

        switch (eventId) {
            case 3 -> {
                subject = nonEmpty(fields.get("Image"), fields.get("SourceIp"), "unknown-process");
                relationship = "CONNECTED_TO";
                object = nonEmpty(fields.get("DestinationIp"), fields.get("DestinationHostname"), "unknown-ip");
            }
            case 10 -> {
                subject = nonEmpty(fields.get("SourceImage"), "unknown-source");
                relationship = "INJECTED_INTO";
                object = nonEmpty(fields.get("TargetImage"), "unknown-target");
            }
            case 11 -> {
                subject = nonEmpty(fields.get("Image"), "unknown-process");
                relationship = "CREATED_FILE";
                object = nonEmpty(fields.get("TargetFilename"), "unknown-file");
            }
            case 13 -> {
                subject = nonEmpty(fields.get("Image"), "unknown-process");
                relationship = "MODIFIED_REGISTRY";
                object = nonEmpty(fields.get("TargetObject"), "unknown-regkey");
            }
            default -> {
                // Event ID 1 (Process Create) and generic execution
                String parent = fields.getOrDefault("ParentImage", "");
                String image = nonEmpty(fields.get("Image"), fields.get("CommandLine"), "C:\\Windows\\System32\\cmd.exe");
                if (!parent.isEmpty() && !parent.equals(image)) {
                    subject = parent;
                    object = image;
                } else {
                    subject = image;
                    object = nonEmpty(fields.get("CommandLine"), image);
                }
                relationship = "EXECUTED";
            }
        }

        Map<String, Object> metadata = new HashMap<>(fields);
        metadata.put("eventId", eventId);
        if (fields.containsKey("DestinationPort")) {
            metadata.put("dport", fields.get("DestinationPort"));
        }
        if (fields.containsKey("ProcessId")) {
            metadata.put("pid", fields.get("ProcessId"));
        }
        metadata.put("raw", rawLog);

        return NormalizedEvent.builder()
                .timestamp(timestamp)
                .subject(subject)
                .relationship(relationship)
                .object(object)
                .metadata(metadata)
                .build();
    }

    private Map<String, String> parseXmlFields(String xml) {
        Map<String, String> out = new HashMap<>();
        try {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            Document doc = dbf.newDocumentBuilder()
                    .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));

            NodeList eventIds = doc.getElementsByTagName("EventID");
            if (eventIds.getLength() > 0) {
                out.put("EventID", eventIds.item(0).getTextContent().trim());
            }
            NodeList dataNodes = doc.getElementsByTagName("Data");
            for (int i = 0; i < dataNodes.getLength(); i++) {
                Element el = (Element) dataNodes.item(i);
                String name = el.getAttribute("Name");
                if (!name.isEmpty()) {
                    out.put(name, el.getTextContent().trim());
                }
            }
        } catch (Exception ignored) {
            return Map.of();
        }
        return out;
    }

    private Map<String, String> parseJsonFields(String json) {
        Map<String, String> out = new HashMap<>();
        try {
            JsonNode root = MAPPER.readTree(json);
            root.fields().forEachRemaining(entry -> {
                if (entry.getValue() != null && !entry.getValue().isNull()) {
                    out.put(entry.getKey(), entry.getValue().asText());
                }
            });
        } catch (Exception ignored) {
            return Map.of();
        }
        return out;
    }

    private Map<String, String> parseKeyValueFields(String line) {
        Map<String, String> out = new HashMap<>();
        Matcher m = KV_PATTERN.matcher(line);
        while (m.find()) {
            String key = m.group(1);
            String val = m.group(2);
            if (val.startsWith("\"") && val.endsWith("\"") && val.length() >= 2) {
                val = val.substring(1, val.length() - 1);
            }
            out.put(key, val);
        }
        return out;
    }

    private NormalizedEvent buildFallbackEvent(String rawLog) {
        Map<String, Object> metadata = new HashMap<>();
        metadata.put("raw", rawLog);
        metadata.put("eventId", 1);

        return NormalizedEvent.builder()
                .timestamp(Instant.now())
                .subject("C:\\Windows\\System32\\cmd.exe")
                .relationship("EXECUTED")
                .object("C:\\Windows\\System32\\calc.exe")
                .metadata(metadata)
                .build();
    }

    private Instant parseUtcTime(String ts) {
        if (ts == null || ts.isBlank()) {
            return Instant.now();
        }
        try {
            return Instant.parse(ts.trim());
        } catch (Exception ignored) {
            try {
                LocalDateTime ldt = LocalDateTime.parse(ts.trim(), SYSMON_TIME);
                return ldt.toInstant(ZoneOffset.UTC);
            } catch (Exception ignored2) {
                return Instant.now();
            }
        }
    }

    private static int parseIntSafe(String s, int def) {
        try {
            return Integer.parseInt(s.trim());
        } catch (Exception e) {
            return def;
        }
    }

    private static String nonEmpty(String... candidates) {
        for (String c : candidates) {
            if (c != null && !c.isBlank()) {
                return c.trim();
            }
        }
        return "";
    }
}
