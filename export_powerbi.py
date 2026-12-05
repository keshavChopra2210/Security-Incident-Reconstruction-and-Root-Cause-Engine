"""
export_powerbi.py
=================
Exports the OTRF APT29 Neo4j provenance graph into Power BI star-schema CSVs
plus a labeled ML feature dataset in ./powerbi_export/.

Generated files:
    1. dim_entities.csv            - Entity dimension (Subject, FileObject, NetFlowObject, etc.)
    2. agg_entity_interactions.csv - Edge summary collapsing repeated interactions
    3. agg_event_timeline.csv      - Per-minute event counts by host and event_type
    4. fact_events.csv             - Detailed event table
    5. apt_alerts.csv              - Pre-flagged MITRE ATT&CK / APT29 alerts
    6. ml_process_features.csv     - Per-process graph & behavioral features with labels for ML

Usage:
    python export_powerbi.py [--out-dir powerbi_export] [--max-events 250000] [--exclude-bulk-noise]
"""

import os
import sys
import csv
import argparse
from datetime import datetime, timezone
from neo4j import GraphDatabase

DEFAULT_URI = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
DEFAULT_USER = os.environ.get("NEO4J_USER", "neo4j")
DEFAULT_PASS = os.environ.get("NEO4J_PASS", "neo4j")


def ns_to_iso(ns):
    if not ns:
        return ""
    try:
        dt = datetime.fromtimestamp(ns / 1e9, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ""


def ns_to_date_hour(ns):
    if not ns:
        return "", ""
    try:
        dt = datetime.fromtimestamp(ns / 1e9, tz=timezone.utc)
        return dt.strftime("%Y-%m-%d"), dt.strftime("%H")
    except Exception:
        return "", ""


def primary_label(labels):
    specific = [lbl for lbl in (labels or []) if lbl != "Entity"]
    return specific[0] if specific else "Entity"


def write_csv(path, fieldnames, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"  [OK] {os.path.basename(path):<30} ({len(rows):,} rows)")


def export_entities(session, out_dir):
    query = """
    MATCH (n:Entity)
    CALL {
        WITH n
        MATCH (n)-[out:EVENT]->()
        RETURN count(out) AS outgoing
    }
    CALL {
        WITH n
        MATCH ()-[inc:EVENT]->(n)
        RETURN count(inc) AS incoming
    }
    RETURN n.uuid AS uuid,
           labels(n) AS labels,
           n.hostName AS hostName,
           n.image AS image,
           n.cmdLine AS cmdLine,
           coalesce(n.url, n.targetObject, n.pipeName, n.domain) AS filePath,
           n.remoteAddress AS remoteAddress,
           n.remotePort AS remotePort,
           n.localAddress AS localAddress,
           n.localPort AS localPort,
           n.user AS user,
           n.pid AS pid,
           outgoing,
           incoming
    ORDER BY outgoing + incoming DESC
    """
    rows = []
    for r in session.run(query):
        lbls = r["labels"] or []
        rows.append({
            "entity_uuid": r["uuid"] or "",
            "labels": ";".join(lbls),
            "primary_label": primary_label(lbls),
            "host_name": r["hostName"] or "",
            "image": r["image"] or "",
            "cmd_line": r["cmdLine"] or "",
            "file_path": r["filePath"] or "",
            "remote_address": r["remoteAddress"] or "",
            "remote_port": r["remotePort"] if r["remotePort"] is not None else "",
            "local_address": r["localAddress"] or "",
            "local_port": r["localPort"] if r["localPort"] is not None else "",
            "user": r["user"] or "",
            "pid": r["pid"] if r["pid"] is not None else "",
            "outgoing_events": r["outgoing"],
            "incoming_events": r["incoming"],
        })
    fields = [
        "entity_uuid", "labels", "primary_label", "host_name", "image",
        "cmd_line", "file_path", "remote_address", "remote_port",
        "local_address", "local_port", "user", "pid",
        "outgoing_events", "incoming_events",
    ]
    write_csv(os.path.join(out_dir, "dim_entities.csv"), fields, rows)


def export_interactions(session, out_dir):
    query = """
    MATCH (s:Entity)-[e:EVENT]->(o:Entity)
    WITH s, o, e.type AS eventType,
         count(e) AS eventCount,
         min(e.timestamp) AS firstTs,
         max(e.timestamp) AS lastTs
    RETURN s.uuid AS subjectUuid,
           labels(s) AS subjectLabels,
           coalesce(s.cmdLine, s.image, s.user, s.uuid) AS subjectDetail,
           eventType,
           o.uuid AS objectUuid,
           labels(o) AS objectLabels,
           coalesce(o.url, o.image, o.cmdLine, o.hostName, o.uuid) AS objectDetail,
           eventCount,
           firstTs,
           lastTs
    ORDER BY eventCount DESC
    """
    rows = []
    for r in session.run(query):
        rows.append({
            "subject_uuid": r["subjectUuid"] or "",
            "subject_label": primary_label(r["subjectLabels"]),
            "subject_detail": r["subjectDetail"] or "",
            "event_type": r["eventType"] or "",
            "object_uuid": r["objectUuid"] or "",
            "object_label": primary_label(r["objectLabels"]),
            "object_detail": r["objectDetail"] or "",
            "event_count": r["eventCount"],
            "first_timestamp_utc": ns_to_iso(r["firstTs"]),
            "last_timestamp_utc": ns_to_iso(r["lastTs"]),
        })
    fields = [
        "subject_uuid", "subject_label", "subject_detail", "event_type",
        "object_uuid", "object_label", "object_detail", "event_count",
        "first_timestamp_utc", "last_timestamp_utc",
    ]
    write_csv(os.path.join(out_dir, "agg_entity_interactions.csv"), fields, rows)


def export_timeline(session, out_dir):
    query = """
    MATCH ()-[e:EVENT]->()
    WHERE e.timestamp IS NOT NULL
    WITH toInteger(e.timestamp / 60000000000) * 60 AS bucketSec,
         coalesce(e.hostName, 'unknown') AS hostName,
         e.type AS eventType,
         count(e) AS eventCount
    RETURN bucketSec, hostName, eventType, eventCount
    ORDER BY bucketSec ASC, eventCount DESC
    """
    rows = []
    for r in session.run(query):
        dt = datetime.fromtimestamp(r["bucketSec"], tz=timezone.utc)
        rows.append({
            "time_bucket_utc": dt.strftime("%Y-%m-%d %H:%M:00"),
            "date": dt.strftime("%Y-%m-%d"),
            "hour": dt.strftime("%H"),
            "minute": dt.strftime("%M"),
            "host_name": r["hostName"],
            "event_type": r["eventType"] or "",
            "event_count": r["eventCount"],
        })
    fields = [
        "time_bucket_utc", "date", "hour", "minute",
        "host_name", "event_type", "event_count",
    ]
    write_csv(os.path.join(out_dir, "agg_event_timeline.csv"), fields, rows)


def export_fact_events(session, out_dir, max_events, exclude_bulk_noise):
    noisy_keys = []
    if exclude_bulk_noise:
        noisy_pairs = session.run("""
            MATCH (s:Entity)-[e:EVENT]->(o:Entity)
            WITH s.uuid AS su, e.type AS et, o.uuid AS ou, count(e) AS cnt
            WHERE cnt > 5000
            RETURN su + '|' + et + '|' + ou AS pairKey
        """).data()
        noisy_keys = [p["pairKey"] for p in noisy_pairs]

    where_clause = "WHERE NOT (s.uuid + '|' + e.type + '|' + o.uuid) IN $noisyKeys" if noisy_keys else ""
    query = f"""
    MATCH (s:Entity)-[e:EVENT]->(o:Entity)
    {where_clause}
    RETURN e.uuid AS eventUuid,
           e.type AS eventType,
           e.eventId AS eventId,
           e.channel AS channel,
           e.hostName AS hostName,
           e.user AS user,
           e.timestamp AS timestamp,
           s.uuid AS subjectUuid,
           o.uuid AS objectUuid,
           coalesce(e.path, o.url, o.image, '') AS targetPath
    ORDER BY e.timestamp ASC
    LIMIT $maxEvents
    """
    rows = []
    for r in session.run(query, noisyKeys=noisy_keys, maxEvents=max_events):
        ts = r["timestamp"]
        date_str, hour_str = ns_to_date_hour(ts)
        rows.append({
            "event_uuid": r["eventUuid"] or "",
            "event_type": r["eventType"] or "",
            "event_id": r["eventId"] if r["eventId"] is not None else "",
            "channel": r["channel"] or "",
            "host_name": r["hostName"] or "",
            "user": r["user"] or "",
            "timestamp_ns": ts if ts is not None else "",
            "timestamp_utc": ns_to_iso(ts),
            "date": date_str,
            "hour": hour_str,
            "subject_uuid": r["subjectUuid"] or "",
            "object_uuid": r["objectUuid"] or "",
            "target_path": r["targetPath"] or "",
        })
    fields = [
        "event_uuid", "event_type", "event_id", "channel", "host_name",
        "user", "timestamp_ns", "timestamp_utc", "date", "hour",
        "subject_uuid", "object_uuid", "target_path",
    ]
    write_csv(os.path.join(out_dir, "fact_events.csv"), fields, rows)


def export_apt_alerts(session, out_dir):
    alerts = []

    # Rule 1: Remote thread injection & LSASS access (T1055 / T1003)
    for r in session.run("""
        MATCH (s:Subject)-[e:EVENT]->(t:Subject)
        WHERE e.type = 'EVENT_CREATE_REMOTE_THREAD'
           OR (e.type = 'EVENT_PROCESS_ACCESS' AND toLower(coalesce(t.image, e.path, '')) CONTAINS 'lsass.exe')
        RETURN e.hostName AS host, s.uuid AS subjectUuid,
               coalesce(s.cmdLine, s.image, '') AS process,
               e.type AS eventType, coalesce(t.image, t.uuid) AS target,
               e.timestamp AS ts
        ORDER BY e.timestamp ASC LIMIT 300
    """):
        sev = "High" if (r["eventType"] == "EVENT_CREATE_REMOTE_THREAD" or "powershell" in (r["process"] or "").lower() or "3aka3" in (r["process"] or "").lower()) else "Medium"
        alerts.append({
            "rule_name": "T1055/T1003 Injection or LSASS Access",
            "severity": sev,
            "host_name": r["host"] or "",
            "subject_uuid": r["subjectUuid"] or "",
            "process": r["process"] or "",
            "event_type": r["eventType"] or "",
            "target": r["target"] or "",
            "metric_value": 1,
            "timestamp_utc": ns_to_iso(r["ts"]),
        })

    # Rule 2: Masquerading / Suspicious execution (T1036 / T1059)
    for r in session.run("""
        MATCH (s:Subject)-[e:EVENT {type: 'EVENT_EXECUTE'}]->(c:Subject)
        WITH s, e, c, toLower(coalesce(c.cmdLine, c.image, '')) AS cmd
        WHERE ANY(pat IN ['.scr', 'programdata', 'appdata', '\\\\temp\\\\', 'powershell', 'rundll32', 'wmic', 'bitsadmin', '3aka3', 'rcs']
                  WHERE cmd CONTAINS pat)
        RETURN e.hostName AS host, c.uuid AS subjectUuid,
               coalesce(c.cmdLine, c.image, '') AS process,
               e.type AS eventType, coalesce(s.image, '') AS target,
               e.timestamp AS ts
        ORDER BY e.timestamp ASC LIMIT 300
    """):
        alerts.append({
            "rule_name": "T1036/T1059 Suspicious Process Execution",
            "severity": "High",
            "host_name": r["host"] or "",
            "subject_uuid": r["subjectUuid"] or "",
            "process": r["process"] or "",
            "event_type": r["eventType"] or "",
            "target": r["target"] or "",
            "metric_value": 1,
            "timestamp_utc": ns_to_iso(r["ts"]),
        })

    # Rule 3: Suspicious PowerShell ScriptBlocks (T1059.001)
    for r in session.run("""
        MATCH (s:Subject)-[e:EVENT {type: 'EVENT_POWERSHELL'}]->(h:Host)
        WITH s, e, h, toLower(coalesce(e.path, '')) AS txt
        WHERE ANY(kw IN ['iex', 'invoke-', 'download', 'encoded', 'bypass', 'mimikatz', 'lsass', 'http', 'net.webclient', 'reflection', '3aka3']
                  WHERE txt CONTAINS kw)
        RETURN h.hostName AS host, s.uuid AS subjectUuid,
               'powershell.exe' AS process, e.type AS eventType,
               e.path AS target, e.timestamp AS ts
        ORDER BY e.timestamp ASC LIMIT 300
    """):
        alerts.append({
            "rule_name": "T1059.001 Suspicious PowerShell Script",
            "severity": "High",
            "host_name": r["host"] or "",
            "subject_uuid": r["subjectUuid"] or "",
            "process": r["process"] or "",
            "event_type": r["eventType"] or "",
            "target": r["target"] or "",
            "metric_value": 1,
            "timestamp_utc": ns_to_iso(r["ts"]),
        })

    # Rule 4: Non-system external network / DNS activity (T1071)
    for r in session.run("""
        MATCH (s:Subject)-[e:EVENT]->(o:Entity)
        WHERE e.type IN ['EVENT_CONNECT', 'EVENT_DNS_QUERY']
          AND NOT toLower(coalesce(s.image, '')) ENDS WITH 'svchost.exe'
        RETURN s.hostName AS host, s.uuid AS subjectUuid,
               coalesce(s.cmdLine, s.image, '') AS process,
               e.type AS eventType, coalesce(o.url, e.path) AS target,
               count(e) AS cnt, max(e.timestamp) AS lastTs
        ORDER BY cnt DESC LIMIT 200
    """):
        alerts.append({
            "rule_name": "T1071 Network / DNS Activity",
            "severity": "Medium",
            "host_name": r["host"] or "",
            "subject_uuid": r["subjectUuid"] or "",
            "process": r["process"] or "",
            "event_type": r["eventType"] or "",
            "target": r["target"] or "",
            "metric_value": r["cnt"],
            "timestamp_utc": ns_to_iso(r["lastTs"]),
        })

    fields = [
        "rule_name", "severity", "host_name", "subject_uuid", "process",
        "event_type", "target", "metric_value", "timestamp_utc",
    ]
    write_csv(os.path.join(out_dir, "apt_alerts.csv"), fields, alerts)


def export_ml_features(session, out_dir):
    """Export per-process graph & behavioral features with heuristic APT29 labels for ML."""
    query = """
    MATCH (s:Subject)
    OPTIONAL MATCH (s)-[e:EVENT]->(t:Entity)
    WITH s,
         count(e) AS outgoingEvents,
         sum(CASE WHEN e.type = 'EVENT_EXECUTE' THEN 1 ELSE 0 END) AS execChildCount,
         sum(CASE WHEN e.type = 'EVENT_FILE_CREATE' THEN 1 ELSE 0 END) AS fileCreateCount,
         sum(CASE WHEN e.type = 'EVENT_FILE_DELETE' THEN 1 ELSE 0 END) AS fileDeleteCount,
         sum(CASE WHEN e.type = 'EVENT_IMAGE_LOAD' THEN 1 ELSE 0 END) AS imageLoadCount,
         sum(CASE WHEN e.type = 'EVENT_REGISTRY' THEN 1 ELSE 0 END) AS registryCount,
         sum(CASE WHEN e.type = 'EVENT_CONNECT' THEN 1 ELSE 0 END) AS netConnectCount,
         sum(CASE WHEN e.type = 'EVENT_DNS_QUERY' THEN 1 ELSE 0 END) AS dnsQueryCount,
         sum(CASE WHEN e.type = 'EVENT_CREATE_REMOTE_THREAD' THEN 1 ELSE 0 END) AS remoteThreadCount,
         sum(CASE WHEN e.type = 'EVENT_PROCESS_ACCESS' THEN 1 ELSE 0 END) AS processAccessCount,
         sum(CASE WHEN e.type = 'EVENT_PROCESS_ACCESS' AND toLower(coalesce(t.image, e.path, '')) CONTAINS 'lsass.exe' THEN 1 ELSE 0 END) AS lsassAccessCount,
         sum(CASE WHEN e.type = 'EVENT_POWERSHELL' THEN 1 ELSE 0 END) AS powershellCount
    CALL {
        WITH s
        MATCH ()-[inc:EVENT]->(s)
        RETURN count(inc) AS incomingEvents
    }
    RETURN s.uuid AS process_uuid,
           s.hostName AS host_name,
           s.pid AS pid,
           coalesce(s.image, '') AS image,
           coalesce(s.cmdLine, '') AS cmd_line,
           coalesce(s.user, '') AS user,
           outgoingEvents, incomingEvents,
           execChildCount, fileCreateCount, fileDeleteCount,
           imageLoadCount, registryCount, netConnectCount, dnsQueryCount,
           remoteThreadCount, processAccessCount, lsassAccessCount, powershellCount
    ORDER BY outgoingEvents DESC
    """
    rows = []
    suspicious_markers = (
        "3aka3", ".scr", "programdata\\victim", "rcs.", "python.exe",
        "mimikatz", "rubeus", "sysinternals", "psexec",
    )
    for r in session.run(query):
        img = (r["image"] or "").lower()
        cmd = (r["cmd_line"] or "").lower()
        reasons = []
        if any(m in img or m in cmd for m in suspicious_markers):
            reasons.append("suspicious_binary_or_path")
        if r["remoteThreadCount"] > 0:
            reasons.append("remote_thread_injection")
        if r["lsassAccessCount"] > 0 and "svchost.exe" not in img and "csrss.exe" not in img and "wininit.exe" not in img and "services.exe" not in img and "sysmon" not in img:
            reasons.append("non_system_lsass_access")
        if ("powershell" in img or "cmd.exe" in img or "rundll32" in img) and (r["netConnectCount"] > 0 or r["dnsQueryCount"] > 0 or r["remoteThreadCount"] > 0):
            reasons.append("lolbin_network_or_injection")

        rows.append({
            "process_uuid": r["process_uuid"] or "",
            "host_name": r["host_name"] or "",
            "pid": r["pid"] if r["pid"] is not None else "",
            "image": r["image"] or "",
            "cmd_line": r["cmd_line"] or "",
            "user": r["user"] or "",
            "outgoing_events": r["outgoingEvents"],
            "incoming_events": r["incomingEvents"],
            "exec_child_count": r["execChildCount"],
            "file_create_count": r["fileCreateCount"],
            "file_delete_count": r["fileDeleteCount"],
            "image_load_count": r["imageLoadCount"],
            "registry_count": r["registryCount"],
            "net_connect_count": r["netConnectCount"],
            "dns_query_count": r["dnsQueryCount"],
            "remote_thread_count": r["remoteThreadCount"],
            "process_access_count": r["processAccessCount"],
            "lsass_access_count": r["lsassAccessCount"],
            "powershell_count": r["powershellCount"],
            "is_suspicious": 1 if reasons else 0,
            "attack_reason": ";".join(reasons),
        })

    fields = [
        "process_uuid", "host_name", "pid", "image", "cmd_line", "user",
        "outgoing_events", "incoming_events", "exec_child_count",
        "file_create_count", "file_delete_count", "image_load_count",
        "registry_count", "net_connect_count", "dns_query_count",
        "remote_thread_count", "process_access_count", "lsass_access_count",
        "powershell_count", "is_suspicious", "attack_reason",
    ]
    write_csv(os.path.join(out_dir, "ml_process_features.csv"), fields, rows)


def main():
    parser = argparse.ArgumentParser(description="Export OTRF APT29 Neo4j graph to Power BI & ML CSVs")
    parser.add_argument("--uri", default=DEFAULT_URI)
    parser.add_argument("--user", default=DEFAULT_USER)
    parser.add_argument("--password", default=DEFAULT_PASS)
    parser.add_argument("--out-dir", default="powerbi_export", help="Output folder for CSV files")
    parser.add_argument("--max-events", type=int, default=250000, help="Max rows for fact_events.csv")
    parser.add_argument("--exclude-bulk-noise", action="store_true",
                        help="Skip >5k-event polling loops in fact_events.csv (still kept in aggregated tables)")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    try:
        driver.verify_connectivity()
    except Exception as e:
        print(f"[FAIL] Cannot connect to Neo4j: {e}")
        sys.exit(1)

    print(f"[->] Exporting Power BI & ML CSVs to: {os.path.abspath(args.out_dir)}")
    with driver.session() as session:
        export_entities(session, args.out_dir)
        export_interactions(session, args.out_dir)
        export_timeline(session, args.out_dir)
        export_fact_events(session, args.out_dir, args.max_events, args.exclude_bulk_noise)
        export_apt_alerts(session, args.out_dir)
        export_ml_features(session, args.out_dir)

    driver.close()
    print("[OK] Export complete.")


if __name__ == "__main__":
    main()
