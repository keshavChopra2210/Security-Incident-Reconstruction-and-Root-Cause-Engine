"""
export_powerbi.py
=================
Exports the DARPA TC Theia Neo4j provenance graph into Power BI star-schema
CSVs plus an ML feature table (ml_entity_features.csv) in ./powerbi_export/.

Generated files:
    1. dim_entities.csv            - Entity dimension (Subject, FileObject, NetFlowObject, etc.)
    2. agg_entity_interactions.csv - Edge summary collapsing repetitive event loops
    3. agg_event_timeline.csv      - Per-minute event counts & bytes by event_type
    4. fact_events.csv             - Granular event table (supports --exclude-bulk-noise)
    5. apt_alerts.csv              - Pre-flagged DARPA APT indicators & volume anomalies
    6. ml_entity_features.csv      - Per-entity graph & behavioral features for ML

Usage:
    python export_powerbi.py [--out-dir powerbi_export] [--max-events 250000]
                             [--exclude-bulk-noise] [--ground-truth PATH]
"""

import os
import re
import sys
import csv
import glob
import argparse
from datetime import datetime, timezone
from neo4j import GraphDatabase

DEFAULT_URI = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
DEFAULT_USER = os.environ.get("NEO4J_USER", "neo4j")
DEFAULT_PASS = os.environ.get("NEO4J_PASS", "neo4j")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DARPA_DIR = os.path.join(BASE_DIR, "DARPA_TC")

ENTITY_FEATURE_QUERY = """
MATCH (n:Entity)
OPTIONAL MATCH (n)-[e:EVENT]->(o:Entity)
WITH n,
     count(e) AS outgoing_edges,
     sum(coalesce(e.count, 1)) AS outgoing_events,
     max(coalesce(e.count, 1)) AS max_out_repeat,
     count(DISTINCT o) AS unique_targets,
     count(DISTINCT e.type) AS unique_event_types,
     min(e.timestamp) AS first_out_ts,
     max(e.timestamp) AS last_out_ts,
     sum(CASE WHEN e.type = 'EVENT_WRITE' THEN coalesce(e.count, 1) ELSE 0 END) AS write_count,
     sum(CASE WHEN e.type = 'EVENT_READ' THEN coalesce(e.count, 1) ELSE 0 END) AS read_count,
     sum(CASE WHEN e.type = 'EVENT_OPEN' THEN coalesce(e.count, 1) ELSE 0 END) AS open_count,
     sum(CASE WHEN e.type = 'EVENT_EXECUTE' THEN coalesce(e.count, 1) ELSE 0 END) AS exec_count,
     sum(CASE WHEN e.type IN ['EVENT_FORK', 'EVENT_CLONE'] THEN coalesce(e.count, 1) ELSE 0 END) AS fork_clone_count,
     sum(CASE WHEN e.type IN ['EVENT_CONNECT', 'EVENT_ACCEPT'] THEN coalesce(e.count, 1) ELSE 0 END) AS net_connect_count,
     sum(CASE WHEN e.type IN ['EVENT_SENDMSG', 'EVENT_SENDTO'] THEN coalesce(e.count, 1) ELSE 0 END) AS net_send_count,
     sum(CASE WHEN e.type IN ['EVENT_RECVMSG', 'EVENT_RECVFROM'] THEN coalesce(e.count, 1) ELSE 0 END) AS net_recv_count,
     sum(CASE WHEN e.type = 'EVENT_MMAP' THEN coalesce(e.count, 1) ELSE 0 END) AS mmap_count,
     sum(CASE WHEN e.type = 'EVENT_MPROTECT' THEN coalesce(e.count, 1) ELSE 0 END) AS mprotect_count,
     sum(CASE WHEN e.type = 'EVENT_CHANGE_PRINCIPAL' THEN coalesce(e.count, 1) ELSE 0 END) AS priv_change_count,
     sum(CASE WHEN e.type = 'EVENT_UNLINK' THEN coalesce(e.count, 1) ELSE 0 END) AS unlink_count,
     sum(CASE WHEN e.type = 'EVENT_MODIFY_FILE_ATTRIBUTES' THEN coalesce(e.count, 1) ELSE 0 END) AS chmod_attr_count,
     sum(CASE WHEN e.type = 'EVENT_WRITE' THEN coalesce(e.size, 0) ELSE 0 END) AS total_bytes_written,
     sum(CASE WHEN e.type = 'EVENT_READ' THEN coalesce(e.size, 0) ELSE 0 END) AS total_bytes_read,
     sum(CASE WHEN ANY(pat IN ['/etc/passwd', '/etc/shadow', '/etc/sudoers', '.ssh', 'authorized_keys', '/var/log/sshdlog', '/root/', '.ko']
                       WHERE toLower(coalesce(o.url, o.prop_path, e.path, '')) CONTAINS pat)
              THEN 1 ELSE 0 END) AS sensitive_file_hits,
     sum(CASE WHEN o.remoteAddress IS NOT NULL
                   AND o.remoteAddress <> ''
                   AND NOT o.remoteAddress STARTS WITH '127.'
                   AND NOT o.remoteAddress STARTS WITH '10.'
                   AND NOT o.remoteAddress STARTS WITH '192.168.'
                   AND NOT o.remoteAddress STARTS WITH '172.16.'
                   AND NOT o.remoteAddress STARTS WITH '128.55.12.'
                   AND o.remoteAddress <> '0.0.0.0'
                   AND o.remoteAddress <> '::'
              THEN 1 ELSE 0 END)
     + (CASE WHEN n.remoteAddress IS NOT NULL
                  AND n.remoteAddress <> ''
                  AND NOT n.remoteAddress STARTS WITH '127.'
                  AND NOT n.remoteAddress STARTS WITH '10.'
                  AND NOT n.remoteAddress STARTS WITH '192.168.'
                  AND NOT n.remoteAddress STARTS WITH '172.16.'
                  AND NOT n.remoteAddress STARTS WITH '128.55.12.'
                  AND n.remoteAddress <> '0.0.0.0'
                  AND n.remoteAddress <> '::'
             THEN 1 ELSE 0 END) AS external_net_hits
CALL {
    WITH n
    MATCH (src:Entity)-[inc:EVENT]->(n)
    RETURN count(inc) AS incoming_edges,
           sum(coalesce(inc.count, 1)) AS incoming_events,
           count(DISTINCT src) AS unique_sources
}
WITH *
WHERE outgoing_events + incoming_events > 0
RETURN n.uuid AS entity_uuid,
       labels(n) AS labels,
       coalesce(n.cmdLine, n.prop_path, '') AS cmd_line,
       coalesce(n.url, n.prop_path, '') AS file_path,
       coalesce(n.remoteAddress, '') AS remote_address,
       toInteger(coalesce(n.remotePort, 0)) AS remote_port,
       outgoing_edges, outgoing_events, max_out_repeat,
       incoming_edges, incoming_events,
       unique_sources, unique_targets, unique_event_types,
       CASE WHEN first_out_ts IS NOT NULL AND last_out_ts IS NOT NULL AND last_out_ts > first_out_ts
            THEN toFloat(last_out_ts - first_out_ts) / 1000000000.0
            ELSE 0.0 END AS active_duration_sec,
       first_out_ts, last_out_ts,
       write_count, read_count, open_count, exec_count, fork_clone_count,
       net_connect_count, net_send_count, net_recv_count,
       mmap_count, mprotect_count, priv_change_count, unlink_count, chmod_attr_count,
       total_bytes_written, total_bytes_read,
       sensitive_file_hits, external_net_hits
ORDER BY outgoing_edges + incoming_edges DESC
"""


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


def load_ground_truth_uuids(gt_path: str = None) -> set:
    """Extract hex UUIDs from a starc annotation / ground-truth file if present."""
    paths = []
    if gt_path and os.path.exists(gt_path):
        paths = [gt_path]
    elif os.path.isdir(DARPA_DIR):
        for pat in ("*starc*", "*ground*truth*", "*label*", "*attack*uuid*"):
            paths.extend(glob.glob(os.path.join(DARPA_DIR, pat)))

    uuids = set()
    hex_re = re.compile(r"[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}")
    for p in paths:
        if not os.path.isfile(p) or p.endswith(".pdf"):
            continue
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    for m in hex_re.findall(line):
                        uuids.add(m.replace("-", "").lower())
        except Exception:
            pass
    if uuids:
        print(f"  [INFO] Loaded {len(uuids):,} ground-truth UUIDs from {len(paths)} annotation file(s).")
    return uuids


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
           n.cmdLine AS cmdLine,
           coalesce(n.url, n.prop_path) AS filePath,
           n.remoteAddress AS remoteAddress,
           n.remotePort AS remotePort,
           n.localAddress AS localAddress,
           n.localPort AS localPort,
           n.hostId AS hostId,
           n.cid AS cid,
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
            "cmd_line": r["cmdLine"] or "",
            "file_path": r["filePath"] or "",
            "remote_address": r["remoteAddress"] or "",
            "remote_port": r["remotePort"] if r["remotePort"] is not None else "",
            "local_address": r["localAddress"] or "",
            "local_port": r["localPort"] if r["localPort"] is not None else "",
            "host_id": r["hostId"] or "",
            "cid": r["cid"] if r["cid"] is not None else "",
            "outgoing_events": r["outgoing"],
            "incoming_events": r["incoming"],
        })
    fields = [
        "entity_uuid", "labels", "primary_label", "cmd_line", "file_path",
        "remote_address", "remote_port", "local_address", "local_port",
        "host_id", "cid", "outgoing_events", "incoming_events",
    ]
    write_csv(os.path.join(out_dir, "dim_entities.csv"), fields, rows)


def export_interactions(session, out_dir):
    query = """
    MATCH (s:Entity)-[e:EVENT]->(o:Entity)
    WITH s, o, e.type AS eventType,
         sum(coalesce(e.count, 1)) AS eventCount,
         sum(coalesce(e.size, 0)) AS totalBytes,
         min(coalesce(e.firstTimestamp, e.timestamp)) AS firstTs,
         max(e.timestamp) AS lastTs
    RETURN s.uuid AS subjectUuid,
           labels(s) AS subjectLabels,
           coalesce(s.cmdLine, s.prop_path, s.uuid) AS subjectDetail,
           eventType,
           o.uuid AS objectUuid,
           labels(o) AS objectLabels,
           coalesce(o.url, o.prop_path, o.remoteAddress + ':' + toString(o.remotePort), o.uuid) AS objectDetail,
           eventCount,
           totalBytes,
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
            "total_bytes": r["totalBytes"],
            "first_timestamp_utc": ns_to_iso(r["firstTs"]),
            "last_timestamp_utc": ns_to_iso(r["lastTs"]),
        })
    fields = [
        "subject_uuid", "subject_label", "subject_detail", "event_type",
        "object_uuid", "object_label", "object_detail", "event_count",
        "total_bytes", "first_timestamp_utc", "last_timestamp_utc",
    ]
    write_csv(os.path.join(out_dir, "agg_entity_interactions.csv"), fields, rows)


def export_timeline(session, out_dir):
    query = """
    MATCH ()-[e:EVENT]->()
    WHERE e.timestamp IS NOT NULL
    WITH toInteger(e.timestamp / 60000000000) * 60 AS bucketSec,
         e.type AS eventType,
         sum(coalesce(e.count, 1)) AS eventCount,
         sum(coalesce(e.size, 0)) AS totalBytes
    RETURN bucketSec, eventType, eventCount, totalBytes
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
            "event_type": r["eventType"] or "",
            "event_count": r["eventCount"],
            "total_bytes": r["totalBytes"],
        })
    fields = [
        "time_bucket_utc", "date", "hour", "minute",
        "event_type", "event_count", "total_bytes",
    ]
    write_csv(os.path.join(out_dir, "agg_event_timeline.csv"), fields, rows)


def export_fact_events(session, out_dir, max_events, exclude_bulk_noise):
    noisy_keys = []
    if exclude_bulk_noise:
        noisy_pairs = session.run("""
            MATCH (s:Entity)-[e:EVENT]->(o:Entity)
            WITH s.uuid AS su, e.type AS et, o.uuid AS ou, count(e) AS cnt
            WHERE cnt > 50000
            RETURN su + '|' + et + '|' + ou AS pairKey
        """).data()
        noisy_keys = [p["pairKey"] for p in noisy_pairs]

    where_clause = "WHERE NOT (s.uuid + '|' + e.type + '|' + o.uuid) IN $noisyKeys" if noisy_keys else ""
    query = f"""
    MATCH (s:Entity)-[e:EVENT]->(o:Entity)
    {where_clause}
    RETURN e.uuid AS eventUuid,
           e.type AS eventType,
           e.names AS names,
           e.size AS size,
           e.timestamp AS timestamp,
           s.uuid AS subjectUuid,
           o.uuid AS objectUuid,
           coalesce(e.path, o.url, o.prop_path, '') AS targetPath,
           e.hostId AS hostId,
           e.sequence AS sequence
    LIMIT $maxEvents
    """
    rows = []
    for r in session.run(query, noisyKeys=noisy_keys, maxEvents=max_events):
        ts = r["timestamp"]
        date_str, hour_str = ns_to_date_hour(ts)
        rows.append({
            "event_uuid": r["eventUuid"] or "",
            "event_type": r["eventType"] or "",
            "syscalls": ";".join(r["names"] or []),
            "size_bytes": r["size"] if r["size"] is not None else 0,
            "timestamp_ns": ts if ts is not None else "",
            "timestamp_utc": ns_to_iso(ts),
            "date": date_str,
            "hour": hour_str,
            "subject_uuid": r["subjectUuid"] or "",
            "object_uuid": r["objectUuid"] or "",
            "target_path": r["targetPath"] or "",
            "host_id": r["hostId"] or "",
            "sequence": r["sequence"] if r["sequence"] is not None else "",
        })
    fields = [
        "event_uuid", "event_type", "syscalls", "size_bytes",
        "timestamp_ns", "timestamp_utc", "date", "hour",
        "subject_uuid", "object_uuid", "target_path", "host_id", "sequence",
    ]
    write_csv(os.path.join(out_dir, "fact_events.csv"), fields, rows)


def export_apt_alerts(session, out_dir):
    alerts = []

    for r in session.run("""
        MATCH (s:Entity)-[e:EVENT]->(o:Entity)
        WITH s, e, o, coalesce(o.url, o.prop_path, e.path, '') AS targetPath
        WHERE ANY(pat IN ['/etc/passwd', '/etc/shadow', '/etc/sudoers', '.ssh', 'authorized_keys', '/root/']
                  WHERE toLower(targetPath) CONTAINS pat)
        RETURN s.uuid AS subjectUuid, coalesce(s.cmdLine, s.prop_path, '') AS process,
               e.type AS eventType, targetPath AS target, e.timestamp AS ts
        LIMIT 200
    """):
        alerts.append({
            "rule_name": "Sensitive File Access",
            "severity": "High",
            "subject_uuid": r["subjectUuid"] or "",
            "process": r["process"] or "",
            "event_type": r["eventType"] or "",
            "target": r["target"] or "",
            "metric_value": 1,
            "timestamp_utc": ns_to_iso(r["ts"]),
        })

    for r in session.run("""
        MATCH (s:Entity)-[e:EVENT]->(o:Entity)
        WITH s, e, o,
             toLower(coalesce(s.cmdLine, s.prop_path, '')) AS procStr,
             toLower(coalesce(o.url, o.prop_path, e.path, '')) AS targetStr
        WHERE e.type IN ['EVENT_EXECUTE', 'EVENT_FORK', 'EVENT_CLONE']
           OR ANY(tool IN ['bash', '/bin/sh', 'dash', 'python', 'perl', 'curl', 'wget', 'nc ', 'ncat', 'socat', 'chmod', 'base64', 'modprobe']
                  WHERE procStr CONTAINS tool OR targetStr CONTAINS tool)
        RETURN s.uuid AS subjectUuid, coalesce(s.cmdLine, s.prop_path, '') AS process,
               e.type AS eventType, coalesce(o.url, e.path, o.uuid) AS target, e.timestamp AS ts
        LIMIT 200
    """):
        alerts.append({
            "rule_name": "Suspicious Execution / Tool",
            "severity": "Medium",
            "subject_uuid": r["subjectUuid"] or "",
            "process": r["process"] or "",
            "event_type": r["eventType"] or "",
            "target": r["target"] or "",
            "metric_value": 1,
            "timestamp_utc": ns_to_iso(r["ts"]),
        })

    for r in session.run("""
        MATCH (s:Entity)-[r1:EVENT]->(:Entity)
        WHERE r1.type IN ['EVENT_READ', 'EVENT_OPEN']
        WITH DISTINCT s
        MATCH (s)-[r2:EVENT]->(n:Entity)
        WHERE r2.type IN ['EVENT_CONNECT', 'EVENT_SENDMSG', 'EVENT_SENDTO']
        RETURN s.uuid AS subjectUuid, coalesce(s.cmdLine, s.prop_path, '') AS process,
               r2.type AS eventType,
               coalesce(n.remoteAddress + ':' + toString(n.remotePort), n.uuid) AS target,
               count(r2) AS cnt, max(r2.timestamp) AS lastTs
        LIMIT 200
    """):
        alerts.append({
            "rule_name": "Read + Network Activity",
            "severity": "High",
            "subject_uuid": r["subjectUuid"] or "",
            "process": r["process"] or "",
            "event_type": r["eventType"] or "",
            "target": r["target"] or "",
            "metric_value": r["cnt"],
            "timestamp_utc": ns_to_iso(r["lastTs"]),
        })

    for r in session.run("""
        MATCH (s:Entity)-[e:EVENT]->(o:Entity)
        WITH s, e.type AS eventType, o, count(e) AS cnt, max(e.timestamp) AS lastTs,
             head(collect(e.path)) AS samplePath
        WHERE cnt > 10000
        RETURN s.uuid AS subjectUuid, coalesce(s.cmdLine, s.prop_path, '') AS process,
               eventType, coalesce(o.url, o.prop_path, samplePath, o.uuid) AS target, cnt, lastTs
        ORDER BY cnt DESC LIMIT 50
    """):
        alerts.append({
            "rule_name": "High-Volume Event Burst",
            "severity": "Low",
            "subject_uuid": r["subjectUuid"] or "",
            "process": r["process"] or "",
            "event_type": r["eventType"] or "",
            "target": r["target"] or "",
            "metric_value": r["cnt"],
            "timestamp_utc": ns_to_iso(r["lastTs"]),
        })

    fields = [
        "rule_name", "severity", "subject_uuid", "process",
        "event_type", "target", "metric_value", "timestamp_utc",
    ]
    write_csv(os.path.join(out_dir, "apt_alerts.csv"), fields, alerts)


TA51_SUSPICIOUS_CMD_TOKENS = (
    "scp ", "ssh ", "sudo ", "insmod", "modprobe", "elevate", "inject ",
    "/etc/passwd", "/etc/shadow", "/etc/sudoers", "sshdlog", "glx_alsa",
    "read_scan", "load_helper", "nhra.com", "chmod ", "wget ", "curl ",
    "nc ", "ncat", "socat", "python -c", "bash -c",
)

# Ground-truth attack IOCs directly from TA51_Final_report_E5.pdf (Sections 5.2 & 8.6)
TA51_CONFIRMED_ATTACK_IPS = {"189.141.204.211", "208.203.20.42", "153.4.41.7", "128.55.12.149"}
TA51_CONFIRMED_ATTACK_PATHS = ("/var/log/sshdlog", "/e5/dist/sshd-linux-x64", "www.nhra.com")


def compute_suspicious_cmd_hits(cmd_line: str, file_path: str) -> int:
    blob = f"{cmd_line or ''} {file_path or ''}".lower()
    return sum(1 for tok in TA51_SUSPICIOUS_CMD_TOKENS if tok in blob)


def matches_ta51_confirmed_attack(cmd_line: str, file_path: str, remote_address: str, first_ts, last_ts) -> bool:
    """Match strictly verified TA5.1 THEIA attack IOCs (never benign setup strings)."""
    cmd = (cmd_line or "").lower()
    fp = (file_path or "").lower()
    rem = (remote_address or "").strip()
    if rem in TA51_CONFIRMED_ATTACK_IPS:
        return True
    if any(p in cmd or p in fp for p in TA51_CONFIRMED_ATTACK_PATHS):
        return True
    if ("128.55.12.167" in rem or "128.55.12.167" in cmd) and ("8106" in cmd or "8107" in cmd or "8108" in cmd):
        return True
    # 05/10/2019 17:45-18:22 UTC SSH/scp exfil window
    if first_ts and 1557510300_000_000_000 <= first_ts <= 1557512600_000_000_000:
        if "128.55.12.149" in cmd or "128.55.12.118" in cmd or "128.55.12.51" in rem:
            return True
    return False


def export_ml_features(session, out_dir, gt_uuids: set):
    rows = []
    gt_matches = 0
    for r in session.run(ENTITY_FEATURE_QUERY):
        uid = r["entity_uuid"] or ""
        lbls = r["labels"] or []
        cmd_line = r["cmd_line"] or ""
        file_path = r["file_path"] or ""
        remote_addr = r["remote_address"] or ""
        cmd_hits = compute_suspicious_cmd_hits(cmd_line, file_path)
        ta51_hit = matches_ta51_confirmed_attack(
            cmd_line, file_path, remote_addr, r["first_out_ts"], r["last_out_ts"]
        )
        has_any_gt_source = bool(gt_uuids)
        is_atk = ""
        if uid.lower() in gt_uuids or ta51_hit:
            is_atk = 1
            gt_matches += 1
        elif has_any_gt_source:
            is_atk = 0

        sec_indicator = 1 if (
            ta51_hit
            or r["sensitive_file_hits"] > 0
            or r["external_net_hits"] > 0
            or cmd_hits > 0
            or (r["priv_change_count"] > 0 and (r["exec_count"] > 0 or r["net_connect_count"] > 0))
        ) else 0

        row = {
            "entity_uuid": uid,
            "primary_label": primary_label(lbls),
            "cmd_line": cmd_line,
            "file_path": file_path,
            "remote_address": remote_addr,
            "remote_port": r["remote_port"] or 0,
            "outgoing_edges": r["outgoing_edges"],
            "outgoing_events": r["outgoing_events"],
            "max_out_repeat": r["max_out_repeat"],
            "incoming_edges": r["incoming_edges"],
            "incoming_events": r["incoming_events"],
            "unique_sources": r["unique_sources"],
            "unique_targets": r["unique_targets"],
            "unique_event_types": r["unique_event_types"],
            "active_duration_sec": round(float(r["active_duration_sec"] or 0.0), 3),
            "write_count": r["write_count"],
            "read_count": r["read_count"],
            "open_count": r["open_count"],
            "exec_count": r["exec_count"],
            "fork_clone_count": r["fork_clone_count"],
            "net_connect_count": r["net_connect_count"],
            "net_send_count": r["net_send_count"],
            "net_recv_count": r["net_recv_count"],
            "mmap_count": r["mmap_count"],
            "mprotect_count": r["mprotect_count"],
            "priv_change_count": r["priv_change_count"],
            "unlink_count": r["unlink_count"],
            "chmod_attr_count": r["chmod_attr_count"],
            "total_bytes_written": r["total_bytes_written"],
            "total_bytes_read": r["total_bytes_read"],
            "sensitive_file_hits": r["sensitive_file_hits"],
            "external_net_hits": r["external_net_hits"],
            "suspicious_cmd_hits": cmd_hits,
            "security_indicator_flag": sec_indicator,
            "is_attack": is_atk,
        }
        rows.append(row)

    # Only assign binary 0/1 across all rows if at least one confirmed ground-truth attack entity exists
    if gt_matches > 0 and not gt_uuids:
        for row in rows:
            if row["is_attack"] == "":
                row["is_attack"] = 0

    fields = [
        "entity_uuid", "primary_label", "cmd_line", "file_path", "remote_address", "remote_port",
        "outgoing_edges", "outgoing_events", "max_out_repeat",
        "incoming_edges", "incoming_events", "unique_sources", "unique_targets", "unique_event_types",
        "active_duration_sec", "write_count", "read_count", "open_count", "exec_count",
        "fork_clone_count", "net_connect_count", "net_send_count", "net_recv_count",
        "mmap_count", "mprotect_count", "priv_change_count", "unlink_count", "chmod_attr_count",
        "total_bytes_written", "total_bytes_read", "sensitive_file_hits", "external_net_hits",
        "suspicious_cmd_hits", "security_indicator_flag", "is_attack",
    ]
    write_csv(os.path.join(out_dir, "ml_entity_features.csv"), fields, rows)


def main():
    parser = argparse.ArgumentParser(description="Export DARPA Theia Neo4j graph to Power BI & ML CSVs")
    parser.add_argument("--uri", default=DEFAULT_URI)
    parser.add_argument("--user", default=DEFAULT_USER)
    parser.add_argument("--password", default=DEFAULT_PASS)
    parser.add_argument("--out-dir", default="powerbi_export")
    parser.add_argument("--max-events", type=int, default=250000)
    parser.add_argument("--exclude-bulk-noise", action="store_true",
                        help="Skip >50k-event loop pairs in fact_events.csv")
    parser.add_argument("--ground-truth", default=None,
                        help="Optional path to starc/ground-truth UUID annotation file")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    try:
        driver.verify_connectivity()
    except Exception as e:
        print(f"[FAIL] Cannot connect to Neo4j: {e}")
        sys.exit(1)

    gt_uuids = load_ground_truth_uuids(args.ground_truth)
    print(f"[->] Exporting Power BI & ML CSVs to: {os.path.abspath(args.out_dir)}")
    with driver.session() as session:
        export_entities(session, args.out_dir)
        export_interactions(session, args.out_dir)
        export_timeline(session, args.out_dir)
        export_fact_events(session, args.out_dir, args.max_events, args.exclude_bulk_noise)
        export_apt_alerts(session, args.out_dir)
        export_ml_features(session, args.out_dir, gt_uuids)

    driver.close()
    print("[OK] Export complete.")


if __name__ == "__main__":
    main()
