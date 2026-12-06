package com.forensic.ingestion.controller;

import com.forensic.ingestion.domain.IngestionResponse;
import com.forensic.ingestion.domain.RawLogPayload;
import com.forensic.ingestion.domain.RawLogPayload.LogSource;
import com.forensic.ingestion.service.ForensicPipelineService;
import com.forensic.ingestion.service.GraphStorageService;
import com.forensic.ingestion.service.MerkleTreeService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.BufferedReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/demo")
public class DemoScenarioController {

    private final ForensicPipelineService pipelineService;
    private final GraphStorageService graphStorageService;
    private final MerkleTreeService merkleTreeService;

    public DemoScenarioController(
            ForensicPipelineService pipelineService,
            GraphStorageService graphStorageService,
            MerkleTreeService merkleTreeService
    ) {
        this.pipelineService = pipelineService;
        this.graphStorageService = graphStorageService;
        this.merkleTreeService = merkleTreeService;
    }

    /**
     * Replays a realistic multi-stage APT intrusion blended with normal background noise
     * across UNSW-NB15, Windows Sysmon XML/JSON, Linux Auditd syscalls, and DARPA Theia CDM20.
     * Enforces strictly ascending timestamps for deterministic backward DFS root-cause testing.
     */
    @PostMapping("/replay-apt")
    public ResponseEntity<Map<String, Object>> replayAptScenario(
            @RequestParam(defaultValue = "true") boolean reset
    ) {
        if (reset) {
            graphStorageService.clearGraph(true);
            merkleTreeService.clear();
        }

        Instant base = Instant.now().minus(45, ChronoUnit.MINUTES);
        List<RawLogPayload> scenario = new ArrayList<>();

        // 1. Benign background telemetry (noise that Isolation Forest + DFS must prune)
        scenario.add(payload(LogSource.UNSW_NB15, unswNormal("59.166.0.0", "149.171.126.6", "53", "udp", "dns", base.plusSeconds(10))));
        scenario.add(payload(LogSource.UNSW_NB15, unswNormal("59.166.0.5", "149.171.126.5", "53", "udp", "dns", base.plusSeconds(25))));
        scenario.add(payload(LogSource.UNSW_NB15, unswNormal("59.166.0.1", "149.171.126.9", "80", "tcp", "http", base.plusSeconds(40))));
        scenario.add(payload(LogSource.SYSMON, String.format(
                "{\"EventID\":1,\"UtcTime\":\"%s\",\"ParentImage\":\"explorer.exe\",\"Image\":\"chrome.exe\",\"CommandLine\":\"chrome.exe https://intranet.corp\",\"ProcessId\":\"2204\"}",
                base.plusSeconds(50))));
        scenario.add(payload(LogSource.AUDITD, String.format(
                "type=SYSCALL msg=audit(%d.100:101): arch=c000003e syscall=257 success=yes uid=1000 exe=\"/usr/bin/cat\" name=\"/var/log/syslog\"",
                base.plusSeconds(70).getEpochSecond())));

        // 2. Multi-stage APT Campaign (Patient Zero: 185.220.101.4 -> ... -> 198.51.100.77:4444)
        // Hop 1: External Reconnaissance & Spearphish / Exploit delivery
        scenario.add(payload(LogSource.UNSW_NB15, unswAttack("185.220.101.4", "10.40.182.15", "443", "tcp", "http", "Exploits", base.plusSeconds(120))));
        // Hop 2: Sysmon XML EventID 1 - Workstation host invokes outlook.exe -> powershell.exe
        scenario.add(payload(LogSource.SYSMON, String.format(
                "<Event><System><EventID>1</EventID></System><EventData>" +
                        "<Data Name=\"UtcTime\">%s</Data>" +
                        "<Data Name=\"ParentImage\">10.40.182.15</Data>" +
                        "<Data Name=\"Image\">outlook.exe</Data>" +
                        "<Data Name=\"ProcessId\">4112</Data>" +
                        "</EventData></Event>",
                base.plusSeconds(180))));
        scenario.add(payload(LogSource.SYSMON, String.format(
                "<Event><System><EventID>1</EventID></System><EventData>" +
                        "<Data Name=\"UtcTime\">%s</Data>" +
                        "<Data Name=\"ParentImage\">outlook.exe</Data>" +
                        "<Data Name=\"Image\">powershell.exe</Data>" +
                        "<Data Name=\"CommandLine\">powershell.exe -EncodedCommand SQBFAFgA</Data>" +
                        "<Data Name=\"ProcessId\">5520</Data>" +
                        "</EventData></Event>",
                base.plusSeconds(240))));
        // Hop 3: Sysmon EventID 10 - Credential Dumping into lsass.exe
        scenario.add(payload(LogSource.SYSMON, String.format(
                "{\"EventID\":10,\"UtcTime\":\"%s\",\"SourceImage\":\"powershell.exe\",\"TargetImage\":\"lsass.exe\",\"GrantedAccess\":\"0x1010\"}",
                base.plusSeconds(320))));
        // Hop 4: Lateral Movement onto internal DB server 149.171.126.16 via SMB port 445
        scenario.add(payload(LogSource.SYSMON, String.format(
                "{\"EventID\":3,\"UtcTime\":\"%s\",\"Image\":\"lsass.exe\",\"DestinationIp\":\"149.171.126.16\",\"DestinationPort\":\"445\",\"Protocol\":\"tcp\"}",
                base.plusSeconds(420))));
        // Hop 5: Linux Auditd / DB host archive creation & sensitive file read
        scenario.add(payload(LogSource.AUDITD, String.format(
                "type=SYSCALL msg=audit(%d.420:204): arch=c000003e syscall=257 success=yes uid=0 exe=\"149.171.126.16\" name=\"/etc/shadow\"",
                base.plusSeconds(500).getEpochSecond())));
        scenario.add(payload(LogSource.THEIA, String.format(
                "{\"record_type\":\"RECORD_EVENT\",\"cdm_version\":20,\"session\":1,\"source\":\"SOURCE_LINUX_AUDIT_TRACE\",\"host_id\":\"host-db-01\"," +
                        "\"datum\":{\"type\":\"EVENT_WRITE\",\"subject\":\"149.171.126.16\",\"predicateObjectPath\":\"/opt/db/customer_dump.zip\",\"size\":84500000,\"timestampNanos\":%d}}",
                base.plusSeconds(580).getEpochSecond() * 1_000_000_000L)));
        // Hop 6: Data Exfiltration from staged DB archive / server out to C2 drop server 198.51.100.77:4444
        scenario.add(payload(LogSource.SYSMON, String.format(
                "{\"EventID\":3,\"UtcTime\":\"%s\",\"Image\":\"/opt/db/customer_dump.zip\",\"DestinationIp\":\"198.51.100.77\",\"DestinationPort\":\"4444\",\"Protocol\":\"tcp\"}",
                base.plusSeconds(660))));

        // Secondary UNSW reconnaissance -> exploit campaign on host 149.171.126.18
        scenario.add(payload(LogSource.UNSW_NB15, unswAttack("175.45.176.3", "175.45.176.2", "8080", "tcp", "-", "Reconnaissance", base.plusSeconds(720))));
        scenario.add(payload(LogSource.UNSW_NB15, unswAttack("175.45.176.2", "149.171.126.18", "80", "tcp", "http", "Exploits", base.plusSeconds(780))));

        List<IngestionResponse> responses = pipelineService.processBatch(scenario);
        return ResponseEntity.ok(Map.of(
                "scenario", "APT_MULTI_STAGE_PLUS_UNSW",
                "ingestedCount", responses.size(),
                "merkleRoot", merkleTreeService.getRootHash(),
                "recommendedTarget", "198.51.100.77"
        ));
    }

    /**
     * Streams authentic network telemetry rows directly from UNSW-NB15_1.csv
     * (including both baseline traffic and recorded attacks).
     */
    @PostMapping("/replay-unsw")
    public ResponseEntity<Map<String, Object>> replayUnswCsv(
            @RequestParam(defaultValue = "35") int limit,
            @RequestParam(defaultValue = "false") boolean reset
    ) {
        if (reset) {
            graphStorageService.clearGraph(true);
            merkleTreeService.clear();
        }

        Path csvPath = Path.of("UNSW-NB15_1.csv");
        if (!Files.exists(csvPath)) {
            return ResponseEntity.badRequest().body(Map.of("error", "UNSW-NB15_1.csv not found in workspace"));
        }

        int capped = Math.min(Math.max(1, limit), 150);
        List<IngestionResponse> responses = new ArrayList<>();
        try (BufferedReader br = Files.newBufferedReader(csvPath, StandardCharsets.UTF_8)) {
            String line;
            while ((line = br.readLine()) != null && responses.size() < capped) {
                if (line.isBlank()) continue;
                responses.add(pipelineService.process(payload(LogSource.UNSW_NB15, line)));
            }
        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(Map.of("error", e.getMessage()));
        }

        return ResponseEntity.ok(Map.of(
                "scenario", "UNSW_NB15_LIVE_STREAM",
                "ingestedCount", responses.size(),
                "merkleRoot", merkleTreeService.getRootHash()
        ));
    }

    private static RawLogPayload payload(LogSource src, String raw) {
        RawLogPayload p = new RawLogPayload();
        p.setSource(src);
        p.setRawLog(raw);
        return p;
    }

    private static String unswNormal(String src, String dst, String dport, String proto, String svc, Instant ts) {
        long sec = ts.getEpochSecond();
        return String.format("%s,51422,%s,%s,%s,CON,0.002,132,164,31,29,0,0,%s,480000,590000,2,2,0,0,0,0,66,82,0,0,0,0,%d,%d,0.01,0.01,0,0,0,0,0,0,0,0,4,6,3,4,1,1,2,,0",
                src, dst, dport, proto, svc, sec, sec);
    }

    private static String unswAttack(String src, String dst, String dport, String proto, String svc, String cat, Instant ts) {
        long sec = ts.getEpochSecond();
        return String.format("%s,60311,%s,%s,%s,INT,0.85,18400,240,254,0,4,0,%s,95000000,1200,18,2,255,0,0,0,1022,120,0,0,0,0,%d,%d,1.2,0.5,0.1,0.05,0.05,0,6,0,0,0,1,1,1,1,1,1,1,%s,1",
                src, dst, dport, proto, svc, sec, sec, cat);
    }
}
