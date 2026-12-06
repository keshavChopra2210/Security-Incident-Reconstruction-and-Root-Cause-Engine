package com.forensic.ingestion.parser;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.forensic.ingestion.domain.NormalizedEvent;
import com.forensic.ingestion.domain.RawLogPayload.LogSource;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Universal custom-log parser (LogSource.CUSTOM) designed for arbitrary panel/user logs.
 * Automatically delegates to strict specialized parsers when recognized, and otherwise
 * extracts entities, actions, timestamps, and metadata from arbitrary JSON, key=value,
 * syslog/firewall lines, or unstructured text without returning hardcoded mock data.
 */
@Component
public class AutoCustomParser implements LogParser {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Pattern KV_PATTERN = Pattern.compile("(\\w+)=(\"[^\"]*\"|\\S+)");
    private static final Pattern IPV4 = Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
    private static final Pattern UNIX_PATH = Pattern.compile("(?:^|\\s)(/[a-zA-Z0-9_./-]+)");
    private static final Pattern WIN_PATH = Pattern.compile("[A-Za-z]:\\\\[^\\s\"']+");
    private static final Pattern EXE_NAME = Pattern.compile("\\b([\\w.-]+\\.(?:exe|sh|py|ps1|bat|dll))\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern PORT_PATTERN = Pattern.compile("(?:(?:d?port|DestinationPort)\\s*[:=]?\\s*|\\d{1,3}(?:\\.\\d{1,3}){3}:)(\\d{1,5})\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern USER_PATTERN = Pattern.compile("(?:for\\s+(?:invalid\\s+user\\s+)?|user=|uid=)(\\w+)\\b", Pattern.CASE_INSENSITIVE);

    private static final List<String> SUBJECT_KEYS = List.of(
            "subject", "src", "src_ip", "srcip", "source", "sourceip", "client_ip",
            "actor", "user", "username", "parentimage", "sourceimage", "image", "process", "host", "from"
    );
    private static final List<String> OBJECT_KEYS = List.of(
            "object", "dst", "dst_ip", "dstip", "dest", "destination", "destinationip",
            "target", "targetimage", "targetfilename", "file", "path", "url", "uri", "server", "commandline", "to"
    );
    private static final List<String> REL_KEYS = List.of(
            "relationship", "action", "event", "event_type", "type", "status", "method", "syscall", "attack_cat", "op"
    );
    private static final List<String> TS_KEYS = List.of(
            "timestamp", "time", "ts", "utctime", "@timestamp", "datetime"
    );

    private final SysmonParser sysmonParser;
    private final AuditdParser auditdParser;
    private final TheiaParser theiaParser;
    private final UnswNb15Parser unswNb15Parser;
    private final Darpa98Parser darpa98Parser;

    public AutoCustomParser(
            SysmonParser sysmonParser,
            AuditdParser auditdParser,
            TheiaParser theiaParser,
            UnswNb15Parser unswNb15Parser,
            Darpa98Parser darpa98Parser
    ) {
        this.sysmonParser = sysmonParser;
        this.auditdParser = auditdParser;
        this.theiaParser = theiaParser;
        this.unswNb15Parser = unswNb15Parser;
        this.darpa98Parser = darpa98Parser;
    }

    @Override
    public boolean supports(LogSource source) {
        return source == LogSource.CUSTOM;
    }

    @Override
    public NormalizedEvent parse(String rawLog) {
        if (rawLog == null || rawLog.isBlank()) {
            throw new IllegalArgumentException("Custom log payload cannot be empty");
        }
        String trimmed = rawLog.trim();

        // 1. Auto-detect strict formats first
        if (trimmed.startsWith("<Event")) {
            return sysmonParser.parse(trimmed);
        }
        if (trimmed.startsWith("{") && trimmed.contains("\"record_type\"")) {
            return theiaParser.parse(trimmed);
        }
        if (trimmed.contains("type=SYSCALL") || trimmed.contains("msg=audit(")) {
            return auditdParser.parse(trimmed);
        }
        if (trimmed.split(",", -1).length >= 49) {
            return unswNb15Parser.parse(trimmed);
        }
        if (trimmed.matches("^\\d+\\s+\\d{2}/\\d{2}/\\d{4}\\s+.*")) {
            return darpa98Parser.parse(trimmed);
        }

        // 2. Arbitrary JSON object
        if (trimmed.startsWith("{")) {
            Map<String, Object> fields = parseAnyJson(trimmed);
            if (!fields.isEmpty()) {
                return buildFromFieldMap(fields, trimmed);
            }
        }

        // 3. Key=value logs (firewall, CEF-style, custom app logs)
        Map<String, Object> kvFields = parseKv(trimmed);
        if (kvFields.size() >= 2) {
            return buildFromFieldMap(kvFields, trimmed);
        }

        // 4. Syslog / unstructured text heuristic extraction
        return parseUnstructuredText(trimmed);
    }

    private NormalizedEvent buildFromFieldMap(Map<String, Object> fields, String rawLog) {
        Map<String, String> lowerLookup = new HashMap<>();
        fields.forEach((k, v) -> lowerLookup.put(k.toLowerCase(), String.valueOf(v)));

        String subject = firstMatch(lowerLookup, SUBJECT_KEYS);
        String object = firstMatch(lowerLookup, OBJECT_KEYS);
        String rel = firstMatch(lowerLookup, REL_KEYS);
        String tsStr = firstMatch(lowerLookup, TS_KEYS);

        // Fallback to regex extraction from full text for any missing entity
        List<String> ips = extractAll(IPV4, rawLog);
        if (subject.isEmpty()) {
            subject = !ips.isEmpty() ? ips.get(0) : extractFirst(EXE_NAME, rawLog, "custom-actor");
        }
        if (object.isEmpty()) {
            if (ips.size() >= 2) {
                object = ips.get(1);
            } else {
                String path = extractFirst(WIN_PATH, rawLog, "");
                if (path.isEmpty()) path = extractFirst(UNIX_PATH, rawLog, "");
                object = !path.isEmpty() ? path : (!ips.isEmpty() && !ips.get(0).equals(subject) ? ips.get(0) : "local-host");
            }
        }
        if (rel.isEmpty()) {
            rel = inferAction(rawLog);
        } else {
            rel = rel.toUpperCase().replaceAll("[^A-Z0-9_]", "_");
        }

        Map<String, Object> metadata = new HashMap<>(fields);
        String port = extractFirst(PORT_PATTERN, rawLog, "");
        if (!port.isEmpty()) {
            metadata.putIfAbsent("dport", port);
        }
        metadata.put("raw", rawLog);

        return NormalizedEvent.builder()
                .timestamp(parseTimestampOrNow(tsStr))
                .subject(subject)
                .relationship(rel)
                .object(object)
                .metadata(metadata)
                .build();
    }

    private NormalizedEvent parseUnstructuredText(String line) {
        List<String> ips = extractAll(IPV4, line);
        List<String> paths = new ArrayList<>();
        Matcher wm = WIN_PATH.matcher(line);
        while (wm.find()) paths.add(wm.group());
        Matcher um = UNIX_PATH.matcher(line);
        while (um.find()) paths.add(um.group(1));
        List<String> exes = extractAll(EXE_NAME, line);

        String port = extractFirst(PORT_PATTERN, line, "");
        String user = extractFirst(USER_PATTERN, line, "");

        String subject;
        String object;

        if (ips.size() >= 2) {
            subject = ips.get(0);
            object = ips.get(1);
        } else if (ips.size() == 1 && !paths.isEmpty()) {
            subject = ips.get(0);
            object = paths.get(0);
        } else if (ips.size() == 1) {
            subject = ips.get(0);
            object = !exes.isEmpty() ? exes.get(0) : (!user.isEmpty() ? "local-host(" + user + ")" : "local-host");
        } else if (exes.size() >= 2) {
            subject = exes.get(0);
            object = exes.get(1);
        } else if (!exes.isEmpty() && !paths.isEmpty()) {
            subject = exes.get(0);
            object = paths.get(0);
        } else if (!user.isEmpty() && !paths.isEmpty()) {
            subject = "user=" + user;
            object = paths.get(0);
        } else {
            String[] tokens = line.split("\\s+");
            subject = tokens.length > 0 ? tokens[0] : "custom-source";
            object = tokens.length > 1 ? tokens[tokens.length - 1] : "custom-target";
        }

        String rel = inferAction(line);
        Map<String, Object> metadata = new HashMap<>();
        if (!port.isEmpty()) metadata.put("dport", port);
        if (!user.isEmpty()) metadata.put("user", user);
        metadata.put("parserMode", "CUSTOM_AUTO");
        metadata.put("raw", line);

        return NormalizedEvent.builder()
                .timestamp(Instant.now())
                .subject(subject)
                .relationship(rel)
                .object(object)
                .metadata(metadata)
                .build();
    }

    private static String inferAction(String text) {
        String lower = text.toLowerCase();
        if (lower.contains("failed password") || lower.contains("brute") || lower.contains("invalid user")) {
            return "ATTACK_BRUTE_FORCE";
        }
        if (lower.contains("sql") && lower.contains("inject")) return "ATTACK_SQL_INJECTION";
        if (lower.contains("exploit") || lower.contains("rce")) return "ATTACK_EXPLOITS";
        if (lower.contains("scan") || lower.contains("recon") || lower.contains("nmap")) return "ATTACK_RECONNAISSANCE";
        if (lower.contains("exfil") || lower.contains("upload") || lower.contains("steal")) return "EXFILTRATED";
        if (lower.contains("inject") || lower.contains("mimikatz") || lower.contains("dump")) return "INJECTED_INTO";
        if (lower.contains("lateral") || lower.contains("smb") || lower.contains("psexec")) return "LATERAL_MOVEMENT";
        if (lower.contains("deny") || lower.contains("block") || lower.contains("drop")) return "BLOCKED_CONNECTION";
        if (lower.contains("exec") || lower.contains("spawn") || lower.contains("run")) return "EXECUTED";
        if (lower.contains("delet") || lower.contains("unlink") || lower.contains("rm ")) return "DELETED_FILE";
        if (lower.contains("write") || lower.contains("creat") || lower.contains("modif")) return "MODIFIED_FILE";
        if (lower.contains("login") || lower.contains("auth") || lower.contains("ssh")) return "LOGGED_INTO";
        if (lower.contains("connect") || lower.contains("http") || lower.contains("tcp") || lower.contains("udp")) {
            return "CONNECTED_TO";
        }
        return "CUSTOM_EVENT";
    }

    private static Map<String, Object> parseAnyJson(String json) {
        Map<String, Object> out = new HashMap<>();
        try {
            JsonNode root = MAPPER.readTree(json);
            if (!root.isObject()) return out;
            root.fields().forEachRemaining(e -> {
                if (e.getValue() != null && !e.getValue().isNull()) {
                    out.put(e.getKey(), e.getValue().isValueNode() ? e.getValue().asText() : e.getValue().toString());
                }
            });
        } catch (Exception ignored) {
            return Map.of();
        }
        return out;
    }

    private static Map<String, Object> parseKv(String line) {
        Map<String, Object> out = new HashMap<>();
        Matcher m = KV_PATTERN.matcher(line);
        while (m.find()) {
            String v = m.group(2);
            if (v.startsWith("\"") && v.endsWith("\"") && v.length() >= 2) {
                v = v.substring(1, v.length() - 1);
            }
            out.put(m.group(1), v);
        }
        return out;
    }

    private static String firstMatch(Map<String, String> lowerLookup, List<String> keys) {
        for (String k : keys) {
            String val = lowerLookup.get(k);
            if (val != null && !val.isBlank()) return val.trim();
        }
        return "";
    }

    private static List<String> extractAll(Pattern p, String text) {
        List<String> list = new ArrayList<>();
        Matcher m = p.matcher(text);
        while (m.find()) {
            list.add(m.groupCount() >= 1 ? m.group(1) : m.group());
        }
        return list;
    }

    private static String extractFirst(Pattern p, String text, String def) {
        Matcher m = p.matcher(text);
        if (m.find()) {
            return m.groupCount() >= 1 ? m.group(1) : m.group();
        }
        return def;
    }

    private static Instant parseTimestampOrNow(String ts) {
        if (ts == null || ts.isBlank()) return Instant.now();
        try {
            return Instant.parse(ts);
        } catch (Exception ignored) {
            return Instant.now();
        }
    }
}
