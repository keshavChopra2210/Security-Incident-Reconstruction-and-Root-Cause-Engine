package com.forensic.ingestion.parser;

import com.forensic.ingestion.domain.NormalizedEvent;
import com.forensic.ingestion.domain.RawLogPayload.LogSource;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ParsersTest {

    @Test
    void testSysmonParserFallbackAndRealXmlJson() {
        SysmonParser parser = new SysmonParser();
        assertTrue(parser.supports(LogSource.SYSMON));
        assertFalse(parser.supports(LogSource.AUDITD));

        // Legacy mock fallback compatibility
        NormalizedEvent mockEvent = parser.parse("mock raw log");
        assertNotNull(mockEvent);
        assertEquals("C:\\Windows\\System32\\cmd.exe", mockEvent.getSubject());
        assertEquals("EXECUTED", mockEvent.getRelationship());
        assertEquals("C:\\Windows\\System32\\calc.exe", mockEvent.getObject());

        // Real Sysmon XML EventID 1 (Process Create)
        String xml = "<Event><System><EventID>1</EventID></System><EventData>"
                + "<Data Name=\"UtcTime\">2026-10-15T10:00:00Z</Data>"
                + "<Data Name=\"ParentImage\">C:\\Program Files\\outlook.exe</Data>"
                + "<Data Name=\"Image\">C:\\Windows\\System32\\powershell.exe</Data>"
                + "<Data Name=\"ProcessId\">4420</Data>"
                + "</EventData></Event>";
        NormalizedEvent xmlEv = parser.parse(xml);
        assertEquals("C:\\Program Files\\outlook.exe", xmlEv.getSubject());
        assertEquals("EXECUTED", xmlEv.getRelationship());
        assertEquals("C:\\Windows\\System32\\powershell.exe", xmlEv.getObject());
        assertEquals("4420", xmlEv.getMetadata().get("pid"));

        // Real Sysmon JSON EventID 3 (Network Connect)
        String json = "{\"EventID\":3,\"UtcTime\":\"2026-10-15T10:02:00Z\",\"Image\":\"powershell.exe\",\"DestinationIp\":\"185.220.101.4\",\"DestinationPort\":\"4444\"}";
        NormalizedEvent netEv = parser.parse(json);
        assertEquals("powershell.exe", netEv.getSubject());
        assertEquals("CONNECTED_TO", netEv.getRelationship());
        assertEquals("185.220.101.4", netEv.getObject());
        assertEquals("4444", netEv.getMetadata().get("dport"));

        // Real Sysmon JSON EventID 10 (Process Injection)
        String injJson = "{\"EventID\":10,\"SourceImage\":\"powershell.exe\",\"TargetImage\":\"lsass.exe\"}";
        NormalizedEvent injEv = parser.parse(injJson);
        assertEquals("INJECTED_INTO", injEv.getRelationship());
        assertEquals("lsass.exe", injEv.getObject());
    }

    @Test
    void testAuditdParserFallbackAndRealSyscall() {
        AuditdParser parser = new AuditdParser();
        assertTrue(parser.supports(LogSource.AUDITD));
        assertFalse(parser.supports(LogSource.SYSMON));

        // Legacy mock fallback compatibility
        NormalizedEvent mockEvent = parser.parse("mock raw log");
        assertNotNull(mockEvent);
        assertEquals("user_id=1000", mockEvent.getSubject());
        assertEquals("ACCESSED", mockEvent.getRelationship());
        assertEquals("/etc/passwd", mockEvent.getObject());

        // Real Linux Auditd SYSCALL line
        String auditLine = "type=SYSCALL msg=audit(1729000000.123:456): arch=c000003e syscall=257 success=yes uid=0 exe=\"/usr/bin/python3\" name=\"/etc/shadow\"";
        NormalizedEvent realEvent = parser.parse(auditLine);
        assertEquals("/usr/bin/python3", realEvent.getSubject());
        assertEquals("ACCESSED", realEvent.getRelationship());
        assertEquals("/etc/shadow", realEvent.getObject());
        assertEquals(1729000000L, realEvent.getTimestamp().getEpochSecond());
    }

    @Test
    void testUnswNb15ParserWithBomAndAttackLabel() {
        UnswNb15Parser parser = new UnswNb15Parser();
        assertTrue(parser.supports(LogSource.UNSW_NB15));

        String normalRow = "\uFEFF59.166.0.0,1390,149.171.126.6,53,udp,CON,0.001055,132,164,31,29,0,0,dns,500473.9,621800.9,2,2,0,0,0,0,66,82,0,0,0,0,1421927414,1421927414,0.017,0.013,0,0,0,0,0,0,0,0,3,7,1,3,1,1,1,,0";
        NormalizedEvent nEv = parser.parse(normalRow);
        assertEquals("59.166.0.0", nEv.getSubject());
        assertEquals("149.171.126.6", nEv.getObject());
        assertEquals("NORMAL_UDP", nEv.getRelationship());
        assertEquals(1421927414L, nEv.getTimestamp().getEpochSecond());

        String attackRow = "175.45.176.3,60311,149.171.126.18,80,tcp,INT,0.85,18400,240,254,0,4,0,http,95000000,1200,18,2,255,0,0,0,1022,120,0,0,0,0,1421927500,1421927501,1.2,0.5,0.1,0.05,0.05,0,6,0,0,0,1,1,1,1,1,1,1,Exploits,1";
        NormalizedEvent aEv = parser.parse(attackRow);
        assertEquals("ATTACK_EXPLOITS", aEv.getRelationship());
        assertEquals("Exploits", aEv.getMetadata().get("attack_cat"));
    }

    @Test
    void testTheiaParserEvent() {
        TheiaParser parser = new TheiaParser();
        assertTrue(parser.supports(LogSource.THEIA));
        String json = "{\"record_type\":\"RECORD_EVENT\",\"cdm_version\":20,\"session\":1,\"source\":\"SOURCE_LINUX_AUDIT_TRACE\",\"host_id\":\"h1\",\"datum\":{\"type\":\"EVENT_WRITE\",\"subject\":\"proc-1\",\"predicateObjectPath\":\"/tmp/drop.sh\",\"timestampNanos\":1729000000000000000}}";
        NormalizedEvent ev = parser.parse(json);
        assertEquals("proc-1", ev.getSubject());
        assertEquals("EVENT_WRITE", ev.getRelationship());
        assertEquals("/tmp/drop.sh", ev.getObject());
    }

    @Test
    void testDarpa98ParserNormalAndAttack() {
        Darpa98Parser parser = new Darpa98Parser();
        assertTrue(parser.supports(LogSource.DARPA_98));

        NormalizedEvent norm = parser.parse("1 07/31/1998 08:30:01 00:00:02 http 1024 80 172.016.112.050 192.168.001.010 0 -");
        assertEquals("172.16.112.50", norm.getSubject());
        assertEquals("192.168.1.10", norm.getObject());
        assertEquals("NORMAL_HTTP", norm.getRelationship());
        assertEquals(2.0, norm.getMetadata().get("dur"));

        NormalizedEvent atk = parser.parse("3 07/31/1998 08:31:12 00:00:00 telnet 1030 23 192.168.001.030 172.016.114.050 1 neptune");
        assertEquals("192.168.1.30", atk.getSubject());
        assertEquals("172.16.114.50", atk.getObject());
        assertEquals("ATTACK_NEPTUNE", atk.getRelationship());
        assertEquals("neptune", atk.getMetadata().get("attack_cat"));
    }

    @Test
    void testAutoCustomParserArbitraryJsonSyslogAndKeyValue() {
        AutoCustomParser parser = new AutoCustomParser(
                new SysmonParser(), new AuditdParser(), new TheiaParser(), new UnswNb15Parser(), new Darpa98Parser()
        );
        assertTrue(parser.supports(LogSource.CUSTOM));

        // Custom JSON
        NormalizedEvent jsonEv = parser.parse("{\"src_ip\":\"203.0.113.50\",\"action\":\"sql_injection\",\"dst_ip\":\"10.0.0.15\",\"dport\":\"443\"}");
        assertEquals("203.0.113.50", jsonEv.getSubject());
        assertEquals("SQL_INJECTION", jsonEv.getRelationship());
        assertEquals("10.0.0.15", jsonEv.getObject());

        // Custom SSH syslog line
        NormalizedEvent syslogEv = parser.parse("Dec 07 03:15:00 db-prod sshd[4412]: Failed password for root from 45.33.32.156 port 51234");
        assertEquals("45.33.32.156", syslogEv.getSubject());
        assertEquals("ATTACK_BRUTE_FORCE", syslogEv.getRelationship());
        assertEquals("51234", syslogEv.getMetadata().get("dport"));

        // Custom key=value firewall line
        NormalizedEvent kvEv = parser.parse("src=10.1.1.5 dst=198.51.100.20 action=exfil dport=8443");
        assertEquals("10.1.1.5", kvEv.getSubject());
        assertEquals("EXFIL", kvEv.getRelationship());
        assertEquals("198.51.100.20", kvEv.getObject());
    }
}
