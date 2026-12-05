"""
theia_to_neo4j.py
=================
Loads the OTRF Security-Datasets APT29 Emulation (Day 1) JSON telemetry
into a Neo4j provenance graph for APT detection, causal tracing, Power BI
analytics, and ML feature extraction.

Usage:
    python theia_to_neo4j.py [--file PATH_TO_JSON] [--clear] [--limit N] [--batch 2000]

Node labels created:
    Entity (base label on all nodes)
    Subject (processes), FileObject, NetFlowObject, DomainObject,
    RegistryKeyObject, IpcObject, Host, Principal

Relationship type created:
    EVENT  (subject)-[:EVENT {type, eventId, timestamp, timestampUtc, hostName, ...}]->(target)
"""

import os
import sys
import json
import time
import argparse
from datetime import datetime, timezone
from collections import defaultdict, Counter

from neo4j import GraphDatabase

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
BASE_DIR     = os.path.dirname(os.path.abspath(__file__))
DEFAULT_FILE = os.path.join(BASE_DIR, "datasets", "apt29", "apt29_evals_day1_manual_2020-05-01225525.json")
DEFAULT_URI  = os.environ.get("NEO4J_URI",  "bolt://localhost:7687")
DEFAULT_USER = os.environ.get("NEO4J_USER", "neo4j")
DEFAULT_PASS = os.environ.get("NEO4J_PASS", "neo4j")
BATCH_SIZE   = 2000
PROGRESS_EVERY = 25_000

INDEXES = [
    "CREATE INDEX entity_uuid   IF NOT EXISTS FOR (n:Entity)            ON (n.uuid)",
    "CREATE INDEX subject_uuid  IF NOT EXISTS FOR (n:Subject)           ON (n.uuid)",
    "CREATE INDEX fileobj_uuid  IF NOT EXISTS FOR (n:FileObject)        ON (n.uuid)",
    "CREATE INDEX netflow_uuid  IF NOT EXISTS FOR (n:NetFlowObject)     ON (n.uuid)",
    "CREATE INDEX domain_uuid   IF NOT EXISTS FOR (n:DomainObject)      ON (n.uuid)",
    "CREATE INDEX reg_uuid      IF NOT EXISTS FOR (n:RegistryKeyObject) ON (n.uuid)",
    "CREATE INDEX ipc_uuid      IF NOT EXISTS FOR (n:IpcObject)         ON (n.uuid)",
    "CREATE INDEX host_uuid     IF NOT EXISTS FOR (n:Host)              ON (n.uuid)",
    "CREATE INDEX principal_uuid IF NOT EXISTS FOR (n:Principal)        ON (n.uuid)",
]


def parse_ts_ns(rec: dict):
    """Parse @timestamp or EventTime into (epoch_ns, iso_utc_str)."""
    raw = rec.get("@timestamp") or rec.get("UtcTime") or rec.get("EventTime")
    if not raw:
        return None, ""
    s = str(raw).strip()
    try:
        if s.endswith("Z"):
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        elif "T" in s:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        else:
            # Formats like "2020-05-01 22:55:56" or "2020-05-02 02:55:56.157"
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        ns = int(dt.timestamp() * 1_000_000_000)
        return ns, dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return None, s[:30]


def clean_guid(val):
    if not val:
        return ""
    return str(val).strip().strip("{}").lower()


def proc_uuid(host, guid, pid=None, image=None):
    g = clean_guid(guid)
    if g and g != "00000000-0000-0000-0000-000000000000":
        return g
    if pid is not None:
        return f"proc|{host}|{pid}|{str(image or '').lower()}"
    return f"hostproc|{host}|{str(image or 'unknown').lower()}"


def safe_str(val, max_len=500):
    if val is None:
        return None
    s = str(val)
    return s[:max_len] if len(s) > max_len else s


def add_entity(nodes_by_label: dict, label: str, uuid: str, props: dict):
    """Merge properties into an in-batch entity dictionary to minimize Cypher updates."""
    if not uuid:
        return
    clean_props = {k: v for k, v in props.items() if v is not None and v != ""}
    existing = nodes_by_label[label].get(uuid)
    if existing is None:
        clean_props["uuid"] = uuid
        nodes_by_label[label][uuid] = clean_props
    else:
        existing.update(clean_props)


def extract_graph_items(rec: dict, nodes_by_label: dict, events: list):
    """Map one Windows/Sysmon/Security/PowerShell JSON record into nodes + EVENT edge."""
    ch = rec.get("Channel", "")
    eid = rec.get("EventID")
    host = rec.get("Hostname") or "unknown-host"
    ts_ns, ts_utc = parse_ts_ns(rec)
    ev_uuid = f"{host}|{ch}|{rec.get('RecordNumber', '')}|{eid}"
    user = rec.get("User") or rec.get("AccountName") or rec.get("SubjectUserName")

    # Always track Host node
    add_entity(nodes_by_label, "Host", f"host|{host.lower()}", {"hostName": host})

    if "Sysmon" in ch:
        src_uid = proc_uuid(
            host,
            rec.get("ProcessGuid") or rec.get("SourceProcessGuid") or rec.get("SourceProcessGUID"),
            rec.get("ProcessId") or rec.get("SourceProcessId"),
            rec.get("Image") or rec.get("SourceImage"),
        )
        src_props = {
            "hostName": host,
            "pid": rec.get("ProcessId") or rec.get("SourceProcessId"),
            "image": safe_str(rec.get("Image") or rec.get("SourceImage")),
            "cmdLine": safe_str(rec.get("CommandLine")),
            "user": safe_str(user),
            "integrityLevel": safe_str(rec.get("IntegrityLevel")),
            "parentProcessGuid": clean_guid(rec.get("ParentProcessGuid")) or None,
        }
        add_entity(nodes_by_label, "Subject", src_uid, src_props)

        base_ev = {
            "uuid": ev_uuid,
            "eventId": eid,
            "channel": "Sysmon",
            "timestamp": ts_ns,
            "timestampUtc": ts_utc,
            "hostName": host,
            "user": safe_str(user),
        }

        if eid == 1:  # ProcessCreate: Parent -> Child
            parent_uid = proc_uuid(
                host,
                rec.get("ParentProcessGuid"),
                rec.get("ParentProcessId"),
                rec.get("ParentImage"),
            )
            add_entity(nodes_by_label, "Subject", parent_uid, {
                "hostName": host,
                "pid": rec.get("ParentProcessId"),
                "image": safe_str(rec.get("ParentImage")),
                "cmdLine": safe_str(rec.get("ParentCommandLine")),
            })
            ev = {**base_ev, "type": "EVENT_EXECUTE", "path": safe_str(rec.get("CommandLine") or rec.get("Image"))}
            events.append({"sub": parent_uid, "obj": src_uid, "props": {k: v for k, v in ev.items() if v is not None}})
            return True

        elif eid == 3:  # NetworkConnect
            dst_ip = rec.get("DestinationIp") or ""
            dst_port = rec.get("DestinationPort")
            proto = rec.get("Protocol") or "tcp"
            net_uid = f"net|{dst_ip}|{dst_port}|{proto}"
            add_entity(nodes_by_label, "NetFlowObject", net_uid, {
                "hostName": host,
                "remoteAddress": dst_ip,
                "remotePort": dst_port,
                "localAddress": rec.get("SourceIp"),
                "localPort": rec.get("SourcePort"),
                "protocol": proto,
                "url": f"{proto}://{dst_ip}:{dst_port}",
            })
            ev = {**base_ev, "type": "EVENT_CONNECT", "path": f"{dst_ip}:{dst_port}", "initiated": rec.get("Initiated")}
            events.append({"sub": src_uid, "obj": net_uid, "props": {k: v for k, v in ev.items() if v is not None}})
            return True

        elif eid in (8, 10):  # CreateRemoteThread / ProcessAccess
            tgt_uid = proc_uuid(
                host,
                rec.get("TargetProcessGuid") or rec.get("TargetProcessGUID"),
                rec.get("TargetProcessId"),
                rec.get("TargetImage"),
            )
            add_entity(nodes_by_label, "Subject", tgt_uid, {
                "hostName": host,
                "pid": rec.get("TargetProcessId"),
                "image": safe_str(rec.get("TargetImage")),
            })
            ev_type = "EVENT_CREATE_REMOTE_THREAD" if eid == 8 else "EVENT_PROCESS_ACCESS"
            ev = {
                **base_ev,
                "type": ev_type,
                "path": safe_str(rec.get("TargetImage")),
                "grantedAccess": safe_str(rec.get("GrantedAccess")),
                "startAddress": safe_str(rec.get("StartAddress")),
            }
            events.append({"sub": src_uid, "obj": tgt_uid, "props": {k: v for k, v in ev.items() if v is not None}})
            return True

        elif eid in (2, 7, 11, 15, 23):  # File events & ImageLoad
            target_file = rec.get("TargetFilename") or rec.get("ImageLoaded") or ""
            if not target_file:
                return False
            file_uid = f"file|{host.lower()}|{target_file.lower()}"
            add_entity(nodes_by_label, "FileObject", file_uid, {
                "hostName": host,
                "url": safe_str(target_file),
                "signed": rec.get("Signed"),
                "signature": safe_str(rec.get("Signature")),
            })
            type_map = {
                2: "EVENT_FILE_TIMESTOMP",
                7: "EVENT_IMAGE_LOAD",
                11: "EVENT_FILE_CREATE",
                15: "EVENT_FILE_STREAM",
                23: "EVENT_FILE_DELETE",
            }
            ev = {**base_ev, "type": type_map[eid], "path": safe_str(target_file)}
            events.append({"sub": src_uid, "obj": file_uid, "props": {k: v for k, v in ev.items() if v is not None}})
            return True

        elif eid in (12, 13, 14):  # Registry events
            reg_path = rec.get("TargetObject") or ""
            if not reg_path:
                return False
            reg_uid = f"reg|{host.lower()}|{reg_path.lower()}"
            add_entity(nodes_by_label, "RegistryKeyObject", reg_uid, {
                "hostName": host,
                "url": safe_str(reg_path),
                "targetObject": safe_str(reg_path),
            })
            ev = {**base_ev, "type": "EVENT_REGISTRY", "path": safe_str(reg_path), "details": safe_str(rec.get("Details"))}
            events.append({"sub": src_uid, "obj": reg_uid, "props": {k: v for k, v in ev.items() if v is not None}})
            return True

        elif eid in (17, 18):  # Named pipes
            pipe_name = rec.get("PipeName") or ""
            if not pipe_name:
                return False
            pipe_uid = f"pipe|{host.lower()}|{pipe_name.lower()}"
            add_entity(nodes_by_label, "IpcObject", pipe_uid, {
                "hostName": host,
                "url": safe_str(pipe_name),
                "pipeName": safe_str(pipe_name),
            })
            ev = {**base_ev, "type": "EVENT_PIPE", "path": safe_str(pipe_name)}
            events.append({"sub": src_uid, "obj": pipe_uid, "props": {k: v for k, v in ev.items() if v is not None}})
            return True

        elif eid == 22:  # DNS query
            qname = rec.get("QueryName") or ""
            if not qname:
                return False
            dom_uid = f"dns|{qname.lower()}"
            add_entity(nodes_by_label, "DomainObject", dom_uid, {
                "hostName": host,
                "url": safe_str(qname),
                "domain": safe_str(qname),
                "queryResults": safe_str(rec.get("QueryResults")),
            })
            ev = {**base_ev, "type": "EVENT_DNS_QUERY", "path": safe_str(qname), "queryResults": safe_str(rec.get("QueryResults"))}
            events.append({"sub": src_uid, "obj": dom_uid, "props": {k: v for k, v in ev.items() if v is not None}})
            return True

        elif eid == 5:  # ProcessTerminate
            host_uid = f"host|{host.lower()}"
            ev = {**base_ev, "type": "EVENT_TERMINATE", "path": safe_str(rec.get("Image"))}
            events.append({"sub": src_uid, "obj": host_uid, "props": {k: v for k, v in ev.items() if v is not None}})
            return True

    elif "PowerShell" in ch and eid == 4104:
        # PowerShell ScriptBlock Execution
        pid = rec.get("ExecutionProcessID")
        src_uid = f"ps|{host}|{pid}"
        add_entity(nodes_by_label, "Subject", src_uid, {
            "hostName": host,
            "pid": pid,
            "image": "powershell.exe",
            "user": safe_str(user),
        })
        host_uid = f"host|{host.lower()}"
        ev = {
            "uuid": ev_uuid,
            "eventId": eid,
            "channel": "PowerShell",
            "type": "EVENT_POWERSHELL",
            "timestamp": ts_ns,
            "timestampUtc": ts_utc,
            "hostName": host,
            "user": safe_str(user),
            "path": safe_str(rec.get("ScriptBlockText"), 400),
        }
        events.append({"sub": src_uid, "obj": host_uid, "props": {k: v for k, v in ev.items() if v is not None}})
        return True

    elif ch.lower() == "security" and eid == 4624:
        # Successful Windows Logon
        target_user = rec.get("TargetUserName") or "unknown"
        domain = rec.get("TargetDomainName") or ""
        src_ip = rec.get("IpAddress") or "local"
        principal_uid = f"user|{domain.lower()}\\{target_user.lower()}"
        add_entity(nodes_by_label, "Principal", principal_uid, {
            "user": target_user,
            "domain": domain,
            "cmdLine": f"{domain}\\{target_user}",
        })
        host_uid = f"host|{host.lower()}"
        ev = {
            "uuid": ev_uuid,
            "eventId": eid,
            "channel": "Security",
            "type": "EVENT_LOGON",
            "timestamp": ts_ns,
            "timestampUtc": ts_utc,
            "hostName": host,
            "user": f"{domain}\\{target_user}",
            "path": f"LogonType={rec.get('LogonType')} From={src_ip}",
        }
        events.append({"sub": principal_uid, "obj": host_uid, "props": {k: v for k, v in ev.items() if v is not None}})
        return True

    return False


def clear_database(driver):
    print("[->] Clearing existing Neo4j data (edges then nodes)...")
    with driver.session() as session:
        while True:
            res = session.run(
                "MATCH ()-[r]->() WITH r LIMIT 50000 DELETE r RETURN count(r) AS deleted"
            ).single()
            if not res or res["deleted"] == 0:
                break
        while True:
            res = session.run(
                "MATCH (n) WITH n LIMIT 10000 DELETE n RETURN count(n) AS deleted"
            ).single()
            if not res or res["deleted"] == 0:
                break
    print("[OK] Database cleared.")


def create_indexes(session):
    print("[->] Creating indexes...")
    for idx in INDEXES:
        session.run(idx)
    print("[OK] Indexes ready.")


def flush_batch(session, nodes_by_label, events, stats):
    if not nodes_by_label and not events:
        return
    with session.begin_transaction() as tx:
        for label, uuid_map in nodes_by_label.items():
            rows = list(uuid_map.values())
            if rows:
                tx.run(
                    f"UNWIND $rows AS row MERGE (n:Entity {{uuid: row.uuid}}) SET n:{label}, n += row",
                    rows=rows,
                )
                stats[f"node_{label}"] += len(rows)
        if events:
            tx.run(
                "UNWIND $rows AS row "
                "MERGE (s:Entity {uuid: row.sub}) "
                "MERGE (o:Entity {uuid: row.obj}) "
                "CREATE (s)-[e:EVENT]->(o) SET e = row.props",
                rows=events,
            )
            stats["events_written"] += len(events)
        tx.commit()


def load_file(driver, json_path: str, batch_size: int, limit: int = None, clear_first: bool = False):
    if clear_first:
        clear_database(driver)
    else:
        with driver.session() as session:
            existing = session.run("MATCH ()-[e:EVENT]->() RETURN count(e) AS cnt LIMIT 1").single()
            if existing and existing["cnt"] > 0:
                print(f"[WARN] Database already contains {existing['cnt']:,} :EVENT edges. Pass --clear for a clean load.")

    print(f"\n[->] Loading: {json_path}")
    print(f"     Batch size: {batch_size}")
    if limit:
        print(f"     Record limit: {limit:,}")
    print()

    with driver.session() as session:
        create_indexes(session)

    nodes_by_label = defaultdict(dict)
    events = []
    stats = Counter()
    t0 = time.time()

    with driver.session() as session:
        with open(json_path, "r", encoding="utf-8") as f:
            for total, line in enumerate(f, start=1):
                if limit and total > limit:
                    break
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                stats["records_read"] += 1
                if extract_graph_items(rec, nodes_by_label, events):
                    stats["records_mapped"] += 1

                if len(events) >= batch_size:
                    flush_batch(session, nodes_by_label, events, stats)
                    nodes_by_label = defaultdict(dict)
                    events = []

                if total % PROGRESS_EVERY == 0:
                    elapsed = time.time() - t0
                    print(
                        f"  {total:>10,} lines | {elapsed:5.1f}s"
                        f" | mapped: {stats['records_mapped']:,} | edges: {stats['events_written']:,}"
                    )

            flush_batch(session, nodes_by_label, events, stats)

    elapsed = time.time() - t0
    print(f"\n=== LOAD COMPLETE in {elapsed:.1f}s ===")
    print(f"  Records read   : {stats['records_read']:,}")
    print(f"  Records mapped : {stats['records_mapped']:,}")
    print(f"  Event edges    : {stats['events_written']:,}")


def main():
    parser = argparse.ArgumentParser(description="Load OTRF APT29 JSON telemetry into Neo4j")
    parser.add_argument("--file", default=DEFAULT_FILE, help="Path to APT29 JSON file")
    parser.add_argument("--uri", default=DEFAULT_URI, help="Neo4j Bolt URI")
    parser.add_argument("--user", default=DEFAULT_USER, help="Neo4j username")
    parser.add_argument("--password", default=DEFAULT_PASS, help="Neo4j password")
    parser.add_argument("--batch", type=int, default=BATCH_SIZE, help="Events per transaction")
    parser.add_argument("--limit", type=int, default=None, help="Max JSON lines to read")
    parser.add_argument("--clear", action="store_true", help="Clear existing Neo4j graph before loading")
    args = parser.parse_args()

    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    try:
        driver.verify_connectivity()
        print(f"[OK] Connected to Neo4j at {args.uri}")
    except Exception as e:
        print(f"[FAIL] Cannot connect to Neo4j: {e}")
        sys.exit(1)

    load_file(driver, args.file, args.batch, args.limit, clear_first=args.clear)
    driver.close()


if __name__ == "__main__":
    main()
