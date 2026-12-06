package com.forensic.ingestion.service;

import com.forensic.ingestion.domain.NormalizedEvent;
import org.springframework.stereotype.Component;

/**
 * Classifies normalized telemetry events into MITRE ATT&CK Tactics and Techniques
 * as proposed in Section 6 (Future Enhancements) of the Mid-Term Report and SRS.
 */
@Component
public class MitreAttackMapper {

    public record MitreTag(String tactic, String technique) {}

    public MitreTag classify(NormalizedEvent event) {
        String rel = event.getRelationship() == null ? "" : event.getRelationship().toUpperCase();
        String sub = event.getSubject() == null ? "" : event.getSubject().toLowerCase();
        String obj = event.getObject() == null ? "" : event.getObject().toLowerCase();
        String metaStr = event.getMetadata() == null ? "" : event.getMetadata().toString().toLowerCase();
        String combined = sub + " " + obj + " " + metaStr;

        if (rel.contains("RECONNAISSANCE") || rel.contains("SCAN") || rel.contains("SATAN")) {
            return new MitreTag("TA0043 Reconnaissance", "T1595 Active Scanning");
        }
        if (rel.contains("PHISH") || rel.contains("INITIAL") || (combined.contains("outlook") && combined.contains("winword"))) {
            return new MitreTag("TA0001 Initial Access", "T1566 Spearphishing Attachment");
        }
        if (rel.contains("EXPLOIT")) {
            return new MitreTag("TA0001 Initial Access", "T1190 Exploit Public-Facing Application");
        }
        if (rel.contains("BRUTE") || rel.contains("CREDENTIAL") || combined.contains("lsass") || combined.contains("mimikatz")
                || combined.contains("/etc/shadow") || combined.contains("/etc/passwd")) {
            return new MitreTag("TA0006 Credential Access", rel.contains("BRUTE") ? "T1110 Brute Force" : "T1003 OS Credential Dumping");
        }
        if (rel.contains("INJECT")) {
            return new MitreTag("TA0005 Defense Evasion", "T1055 Process Injection");
        }
        if (rel.contains("EXFIL") || (rel.contains("CONNECTED_TO") && (combined.contains("4444") || combined.contains("185.220.") || combined.contains("exfil")))) {
            return new MitreTag("TA0010 Exfiltration", "T1041 Exfiltration Over C2 Channel");
        }
        if (rel.contains("LATERAL") || combined.contains("445") || combined.contains("smb") || combined.contains("psexec")) {
            return new MitreTag("TA0008 Lateral Movement", "T1021 Remote Services (SMB/SSH)");
        }
        if (rel.contains("MODIFIED_REGISTRY") || combined.contains("\\run")) {
            return new MitreTag("TA0003 Persistence", "T1547 Boot or Logon Autostart Execution");
        }
        if (rel.contains("EXECUTED") || rel.contains("EVENT_EXECUTE") || rel.contains("EVENT_FORK")
                || combined.contains("powershell") || combined.contains("cmd.exe") || combined.contains("bash")) {
            return new MitreTag("TA0002 Execution", "T1059 Command and Scripting Interpreter");
        }
        if (rel.contains("BACKDOOR") || rel.contains("SHELLCODE") || rel.contains("WORM")) {
            return new MitreTag("TA0011 Command and Control", "T1071 Application Layer Protocol");
        }
        if (rel.contains("DOS") || rel.contains("NEPTUNE") || rel.contains("SMURF") || rel.contains("BACK")) {
            return new MitreTag("TA0040 Impact", "T1498 Network Denial of Service");
        }
        if (rel.contains("FUZZER") || rel.contains("ANALYSIS") || rel.contains("ATTACK_")) {
            return new MitreTag("TA0007 Discovery", "T1046 Network Service Discovery");
        }
        if (rel.contains("WRITE") || rel.contains("CREATED_FILE") || rel.contains("MODIFIED_FILE")) {
            return new MitreTag("TA0002 Execution", "T1105 Ingress Tool Transfer");
        }
        return new MitreTag("Benign Baseline", "Normal Telemetry");
    }
}
