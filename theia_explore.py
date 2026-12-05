"""
theia_explore.py
================
Interactive exploration of the DARPA Theia provenance graph in Neo4j.
Run after theia_to_neo4j.py has loaded the data.

Usage:
    python theia_explore.py [--uri bolt://localhost:7687] [--user neo4j] [--password neo4j]
"""

import os
import sys
import json
import argparse
from neo4j import GraphDatabase

DEFAULT_URI  = os.environ.get("NEO4J_URI",  "bolt://localhost:7687")
DEFAULT_USER = os.environ.get("NEO4J_USER", "neo4j")
DEFAULT_PASS = os.environ.get("NEO4J_PASS", "neo4j")

# ---------------------------------------------------------------------------
# Query library
# ---------------------------------------------------------------------------

QUERIES = {
    "1": {
        "name": "Graph summary — node and edge counts",
        "cypher": """
            MATCH (n) RETURN labels(n) AS nodeType, count(n) AS count ORDER BY count DESC
        """
    },
    "2": {
        "name": "Top 20 most active processes (by outgoing event count)",
        "cypher": """
            MATCH (s:Subject)-[e:EVENT]->()
            WITH s.uuid AS uuid, coalesce(s.image, s.cmdLine, 'N/A') AS image,
                 s.hostName AS host, count(e) AS eventCount,
                 collect(DISTINCT e.type)[0..5] AS sampleTypes
            ORDER BY eventCount DESC LIMIT 20
            RETURN uuid, host, image, eventCount, sampleTypes
        """
    },
    "3": {
        "name": "All distinct event types and their counts",
        "cypher": """
            MATCH ()-[e:EVENT]->()
            RETURN e.type AS eventType, count(e) AS count
            ORDER BY count DESC
        """
    },
    "4": {
        "name": "Most recent 50 events (by timestamp)",
        "cypher": """
            MATCH (s:Entity)-[e:EVENT]->(o:Entity)
            WHERE e.timestamp IS NOT NULL
            RETURN e.timestampUtc AS timeUtc, e.hostName AS host,
                   coalesce(s.image, s.user, s.uuid) AS subject,
                   e.type AS eventType,
                   coalesce(e.path, o.url, o.image, o.uuid) AS target
            ORDER BY e.timestamp DESC LIMIT 50
        """
    },
    "5": {
        "name": "File creation, deletion & timestomping events",
        "cypher": """
            MATCH (s:Entity)-[e:EVENT]->(o:FileObject)
            WHERE e.type IN ['EVENT_FILE_CREATE', 'EVENT_FILE_DELETE', 'EVENT_FILE_TIMESTOMP', 'EVENT_FILE_STREAM']
            RETURN e.timestampUtc AS timeUtc, e.hostName AS host,
                   coalesce(s.image, s.uuid) AS process,
                   e.type AS eventType, o.url AS filePath
            ORDER BY e.timestamp ASC LIMIT 100
        """
    },
    "6": {
        "name": "Process execution chains (EVENT_EXECUTE)",
        "cypher": """
            MATCH (p:Subject)-[e:EVENT {type: 'EVENT_EXECUTE'}]->(c:Subject)
            RETURN e.timestampUtc AS timeUtc, e.hostName AS host,
                   coalesce(p.image, p.uuid) AS parentImage,
                   coalesce(c.cmdLine, c.image, c.uuid) AS childCmdLine,
                   c.user AS user
            ORDER BY e.timestamp ASC LIMIT 100
        """
    },
    "7": {
        "name": "Network connections & DNS queries",
        "cypher": """
            MATCH (s:Subject)-[e:EVENT]->(o:Entity)
            WHERE e.type IN ['EVENT_CONNECT', 'EVENT_DNS_QUERY']
            RETURN e.timestampUtc AS timeUtc, e.hostName AS host,
                   coalesce(s.image, s.uuid) AS process,
                   e.type AS eventType,
                   coalesce(o.url, e.path, o.uuid) AS destination
            ORDER BY e.timestamp ASC LIMIT 100
        """
    },
    "8": {
        "name": "All events for a specific entity UUID (enter UUID when prompted)",
        "cypher": """
            MATCH (s:Entity {uuid: $uuid})-[e:EVENT]->(o:Entity)
            RETURN e.type AS eventType, e.names AS syscall,
                   o.uuid AS target, e.size AS bytes, e.timestamp AS ts
            ORDER BY ts ASC LIMIT 100
        """,
        "params": ["uuid"]
    },
    "9": {
        "name": "Entity connectivity — nodes with most connections",
        "cypher": """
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
            RETURN n.uuid AS uuid, labels(n) AS labels, outgoing, incoming
            ORDER BY outgoing + incoming DESC LIMIT 20
        """
    },
    "10": {
        "name": "Export event subgraph to JSON (first 500 edges, ordered by time)",
        "cypher": """
            MATCH (s:Entity)-[e:EVENT]->(o:Entity)
            WHERE e.timestamp IS NOT NULL
            RETURN s.uuid AS source, o.uuid AS target,
                   e.type AS eventType, e.timestamp AS timestamp,
                   e.names AS names, e.size AS bytes
            ORDER BY e.timestamp ASC LIMIT 500
        """,
        "export": "subgraph_export.json"
    },
    "11": {
        "name": "Events between the same two nodes (repeated interactions)",
        "cypher": """
            MATCH (s:Entity)-[e:EVENT]->(o:Entity)
            WITH s.uuid AS src, o.uuid AS dst, count(e) AS interactions,
                 collect(DISTINCT e.type) AS types
            WHERE interactions > 5
            ORDER BY interactions DESC LIMIT 30
            RETURN src, dst, interactions, types
        """
    },
    "12": {
        "name": "Labeled node details (Subject/FileObject/NetFlowObject/DomainObject)",
        "cypher": """
            MATCH (n)
            WHERE size(labels(n)) > 1
            RETURN labels(n) AS labels, n.uuid AS uuid,
                   coalesce(n.cmdLine, n.image, n.url, n.remoteAddress, 'N/A') AS detail
            LIMIT 50
        """
    },
    "13": {
        "name": "Timeline: event counts per minute across hosts",
        "cypher": """
            MATCH ()-[e:EVENT]->()
            WHERE e.timestamp IS NOT NULL
            WITH toInteger(e.timestamp / 60000000000) * 60 AS minuteSec, count(e) AS cnt
            ORDER BY minuteSec ASC
            RETURN datetime({epochSeconds: minuteSec}) AS timeUtc, cnt
            LIMIT 100
        """
    },
    "14": {
        "name": "APT29: Credential access & injection (CreateRemoteThread / LSASS access)",
        "cypher": """
            MATCH (s:Subject)-[e:EVENT]->(t:Subject)
            WHERE e.type = 'EVENT_CREATE_REMOTE_THREAD'
               OR (e.type = 'EVENT_PROCESS_ACCESS' AND toLower(coalesce(t.image, e.path, '')) CONTAINS 'lsass.exe')
            RETURN e.timestampUtc AS timeUtc, e.hostName AS host,
                   coalesce(s.image, s.uuid) AS sourceProcess,
                   e.type AS eventType,
                   coalesce(t.image, t.uuid) AS targetProcess,
                   e.grantedAccess AS accessMask
            ORDER BY e.timestamp ASC LIMIT 100
        """
    },
    "15": {
        "name": "APT29: Suspicious execution & masquerading (.scr, ProgramData, PowerShell, Rundll32)",
        "cypher": """
            MATCH (s:Subject)-[e:EVENT {type: 'EVENT_EXECUTE'}]->(c:Subject)
            WITH e, s, c, toLower(coalesce(c.cmdLine, c.image, '')) AS cmd
            WHERE ANY(pat IN ['.scr', 'programdata', 'appdata', '\\\\temp\\\\', 'powershell', 'rundll32', 'wmic', 'bitsadmin', '3aka3', 'rcs']
                      WHERE cmd CONTAINS pat)
            RETURN e.timestampUtc AS timeUtc, e.hostName AS host,
                   coalesce(s.image, s.uuid) AS parent,
                   coalesce(c.cmdLine, c.image) AS suspiciousCommand,
                   c.user AS user
            ORDER BY e.timestamp ASC LIMIT 100
        """
    },
    "16": {
        "name": "APT29: Network-active suspicious processes (DNS + Network connections)",
        "cypher": """
            MATCH (s:Subject)-[e:EVENT]->(o:Entity)
            WHERE e.type IN ['EVENT_CONNECT', 'EVENT_DNS_QUERY']
              AND NOT toLower(coalesce(s.image, '')) ENDS WITH 'svchost.exe'
            RETURN s.hostName AS host, coalesce(s.image, s.uuid) AS process,
                   s.cmdLine AS cmdLine, e.type AS eventType,
                   coalesce(o.url, e.path) AS target, count(e) AS cnt
            ORDER BY cnt DESC LIMIT 50
        """
    },
    "17": {
        "name": "APT29: Causal neighborhood trace (1..3 hops around an entity UUID)",
        "cypher": """
            MATCH (center:Entity {uuid: $uuid})-[e:EVENT*1..3]-(other:Entity)
            WITH center, other, last(e) AS lastEv, size(e) AS hops
            RETURN hops,
                   coalesce(other.cmdLine, other.image, other.url, other.remoteAddress, other.uuid) AS connectedEntity,
                   labels(other) AS labels,
                   lastEv.type AS eventType,
                   lastEv.timestampUtc AS timeUtc
            ORDER BY hops ASC, lastEv.timestamp ASC LIMIT 100
        """,
        "params": ["uuid"]
    },
    "18": {
        "name": "APT29: PowerShell ScriptBlock executions (EventID 4104)",
        "cypher": """
            MATCH (s:Subject)-[e:EVENT {type: 'EVENT_POWERSHELL'}]->(h:Host)
            RETURN e.timestampUtc AS timeUtc, h.hostName AS host,
                   e.user AS user, e.path AS scriptBlock
            ORDER BY e.timestamp ASC LIMIT 50
        """
    },
    "19": {
        "name": "ML: Top ML-flagged threat processes & actions (run predict_threats.py first)",
        "cypher": """
            MATCH (s:Subject)
            WHERE s.mlPredicted = 1
            OPTIONAL MATCH (s)-[e:EVENT]->(o:Entity)
            WHERE e.type IN ['EVENT_EXECUTE', 'EVENT_CONNECT', 'EVENT_DNS_QUERY',
                             'EVENT_CREATE_REMOTE_THREAD', 'EVENT_FILE_CREATE', 'EVENT_FILE_DELETE']
            RETURN s.hostName AS host, s.mlThreatProb AS mlProb,
                   coalesce(s.cmdLine, s.image, s.uuid) AS process,
                   e.type AS eventType,
                   coalesce(o.url, o.image, o.cmdLine, e.path) AS target
            ORDER BY s.mlThreatProb DESC, e.timestamp ASC LIMIT 100
        """
    },
}

# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run_query(session, query_def, preset_params=None, as_json=False):
    cypher = query_def.get("cypher")
    params = {}
    preset_params = preset_params or {}
    for p in query_def.get("params", []):
        if preset_params.get(p):
            params[p] = preset_params[p]
        else:
            params[p] = input(f"  Enter {p}: ").strip()

    try:
        result = session.run(cypher, **params)
        rows = list(result)
    except Exception as e:
        # Fallback query (e.g., APOC not available)
        fb = query_def.get("fallback")
        if fb:
            print(f"  [!] Primary query failed ({e}), using fallback...")
            result = session.run(fb, **params)
            rows = list(result)
        else:
            raise

    if not rows:
        if as_json:
            print("[]")
        else:
            print("  (no results)")
        return

    # Export to JSON if requested by query definition or CLI flag
    export_path = query_def.get("export")
    if export_path:
        data = [dict(r) for r in rows]
        with open(export_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)
        print(f"  [OK] Exported {len(data)} rows to {export_path}")
        return

    if as_json:
        print(json.dumps([dict(r) for r in rows], indent=2, default=str))
        return

    # Print as table
    keys = list(rows[0].keys())
    col_widths = {k: max(len(k), max(len(str(r[k])) for r in rows)) for k in keys}
    col_widths = {k: min(v, 50) for k, v in col_widths.items()}

    header = " | ".join(k.ljust(col_widths[k]) for k in keys)
    sep    = "-+-".join("-" * col_widths[k] for k in keys)
    print(f"\n  {header}")
    print(f"  {sep}")
    for row in rows:
        line = " | ".join(str(row[k])[:col_widths[k]].ljust(col_widths[k]) for k in keys)
        print(f"  {line}")
    print(f"\n  ({len(rows)} rows)")


# ---------------------------------------------------------------------------
# Main interactive loop
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Explore DARPA Theia graph in Neo4j")
    parser.add_argument("--uri",      default=DEFAULT_URI)
    parser.add_argument("--user",     default=DEFAULT_USER)
    parser.add_argument("--password", default=DEFAULT_PASS)
    parser.add_argument("--query",    default=None, help="Run a pre-built query number (1-18) and exit")
    parser.add_argument("--uuid",     default=None, help="Entity UUID for parameterized queries (8, 17)")
    parser.add_argument("--cypher",   default=None, help="Run a custom Cypher query and exit")
    parser.add_argument("--json",     action="store_true", help="Output query results as JSON")
    args = parser.parse_args()

    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    try:
        driver.verify_connectivity()
    except Exception as e:
        print(f"[FAIL] Cannot connect to Neo4j: {e}")
        sys.exit(1)

    if args.query or args.cypher:
        with driver.session() as session:
            if args.cypher:
                run_query(session, {"cypher": args.cypher}, as_json=args.json)
            elif args.query in QUERIES:
                q = QUERIES[args.query]
                if not args.json:
                    print(f"\n--- [{args.query}] {q['name']} ---")
                run_query(session, q, preset_params={"uuid": args.uuid}, as_json=args.json)
            else:
                print(f"[FAIL] Unknown query key '{args.query}'. Valid: {', '.join(QUERIES.keys())}")
                driver.close()
                sys.exit(1)
        driver.close()
        return

    print("\n" + "=" * 60)
    print("  DARPA Theia — Neo4j Provenance Explorer")
    print("=" * 60)
    print(f"  Connected to: {args.uri}")
    print()

    while True:
        print("\nAvailable queries:")
        for key, q in QUERIES.items():
            print(f"  [{key:>2}] {q['name']}")
        print("  [ q] Quit")
        print("  [ c] Custom Cypher query")
        print()

        choice = input("Select query > ").strip().lower()

        if choice == "q":
            break
        elif choice == "c":
            cypher = input("Enter Cypher query: ").strip()
            if not cypher:
                continue
            with driver.session() as session:
                run_query(session, {"cypher": cypher}, as_json=args.json)
        elif choice in QUERIES:
            q = QUERIES[choice]
            print(f"\n--- {q['name']} ---")
            with driver.session() as session:
                try:
                    run_query(session, q, as_json=args.json)
                except Exception as e:
                    print(f"  [ERROR] {e}")
        else:
            print("  Unknown choice, try again.")

    driver.close()
    print("\n[OK] Bye!")

if __name__ == "__main__":
    main()
