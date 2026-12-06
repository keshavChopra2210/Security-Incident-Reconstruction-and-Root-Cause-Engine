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
        "name": "Top 20 most active entities (by outgoing event count)",
        "cypher": """
            MATCH (s:Entity)-[e:EVENT]->()
            WITH s.uuid AS uuid, count(e) AS eventCount,
                 collect(DISTINCT e.type)[0..5] AS sampleTypes
            ORDER BY eventCount DESC LIMIT 20
            RETURN uuid, eventCount, sampleTypes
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
            RETURN s.uuid AS subject, e.type AS eventType,
                   e.names AS syscall, e.size AS bytes,
                   o.uuid AS object, e.timestamp AS ts
            ORDER BY e.timestamp DESC LIMIT 50
        """
    },
    "5": {
        "name": "File write events (write syscall, ordered by size)",
        "cypher": """
            MATCH (s:Entity)-[e:EVENT]->(o:Entity)
            WHERE e.type = 'EVENT_WRITE'
            RETURN s.uuid AS subject, o.uuid AS object,
                   e.size AS bytes, e.timestamp AS ts,
                   e.names AS syscall
            ORDER BY bytes DESC LIMIT 50
        """
    },
    "6": {
        "name": "Execute/fork/clone events (process spawning)",
        "cypher": """
            MATCH (s:Entity)-[e:EVENT]->(t:Entity)
            WHERE e.type IN ['EVENT_EXECUTE', 'EVENT_FORK', 'EVENT_CLONE']
            RETURN s.uuid AS parent, e.type AS how, t.uuid AS child,
                   e.timestamp AS ts
            ORDER BY ts ASC LIMIT 50
        """
    },
    "7": {
        "name": "Network-related events (connect/send/recv)",
        "cypher": """
            MATCH (s:Entity)-[e:EVENT]->(o:Entity)
            WHERE e.type IN ['EVENT_CONNECT','EVENT_ACCEPT','EVENT_SENDMSG',
                             'EVENT_RECVMSG','EVENT_SENDTO','EVENT_RECVFROM']
            RETURN s.uuid AS subject, e.type AS eventType,
                   o.uuid AS netObject, e.timestamp AS ts
            ORDER BY ts ASC LIMIT 50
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
        "name": "Labeled node details (Subject/FileObject/NetFlowObject if present)",
        "cypher": """
            MATCH (n)
            WHERE size(labels(n)) > 1
            RETURN labels(n) AS labels, n.uuid AS uuid,
                   coalesce(n.cmdLine, n.url, n.localAddress, 'N/A') AS detail
            LIMIT 50
        """
    },
    "13": {
        "name": "Timeline: event counts per second (activity heatmap)",
        "cypher": """
            MATCH ()-[e:EVENT]->()
            WHERE e.timestamp IS NOT NULL
            WITH toInteger(e.timestamp / 1000000000) AS second, count(e) AS cnt
            ORDER BY second ASC
            RETURN datetime({epochSeconds: second}) AS time, cnt
            LIMIT 100
        """
    },
    "14": {
        "name": "APT: Sensitive file access (/etc/passwd, /etc/shadow, .ssh, /root)",
        "cypher": """
            MATCH (s:Entity)-[e:EVENT]->(o:Entity)
            WITH s, e, o, coalesce(o.url, o.prop_path, e.path, '') AS targetPath
            WHERE ANY(pat IN ['/etc/passwd', '/etc/shadow', '/etc/sudoers', '.ssh', 'authorized_keys', '/root/']
                      WHERE toLower(targetPath) CONTAINS pat)
            RETURN s.uuid AS subject, coalesce(s.cmdLine, s.prop_path, 'N/A') AS process,
                   e.type AS eventType, targetPath AS filePath, e.timestamp AS ts
            ORDER BY ts ASC LIMIT 100
        """
    },
    "15": {
        "name": "APT: Suspicious shell / tool execution (bash, python, curl, wget, nc)",
        "cypher": """
            MATCH (s:Entity)-[e:EVENT]->(o:Entity)
            WITH s, e, o,
                 toLower(coalesce(s.cmdLine, s.prop_path, '')) AS procStr,
                 toLower(coalesce(o.url, o.prop_path, e.path, '')) AS targetStr
            WHERE e.type IN ['EVENT_EXECUTE', 'EVENT_FORK', 'EVENT_CLONE']
               OR ANY(tool IN ['bash', '/bin/sh', 'dash', 'python', 'perl', 'curl', 'wget', 'nc ', 'ncat', 'socat', 'chmod', 'base64', 'modprobe']
                      WHERE procStr CONTAINS tool OR targetStr CONTAINS tool)
            RETURN s.uuid AS subject, coalesce(s.cmdLine, s.prop_path, 'N/A') AS process,
                   e.type AS eventType, coalesce(o.url, e.path, o.uuid) AS target, e.timestamp AS ts
            ORDER BY ts ASC LIMIT 100
        """
    },
    "16": {
        "name": "APT: Potential data exfiltration (file read + outbound network)",
        "cypher": """
            MATCH (s:Entity)-[r1:EVENT]->(f:Entity)
            WHERE r1.type IN ['EVENT_READ', 'EVENT_OPEN']
            WITH DISTINCT s
            MATCH (s)-[r2:EVENT]->(n:Entity)
            WHERE r2.type IN ['EVENT_CONNECT', 'EVENT_SENDMSG', 'EVENT_SENDTO']
            RETURN s.uuid AS subject, coalesce(s.cmdLine, s.prop_path, 'N/A') AS process,
                   r2.type AS netEvent,
                   coalesce(n.remoteAddress + ':' + toString(n.remotePort), n.uuid) AS remoteTarget,
                   count(r2) AS netCount
            ORDER BY netCount DESC LIMIT 50
        """
    },
    "17": {
        "name": "APT: Causal neighborhood trace (1..3 hops around an entity UUID)",
        "cypher": """
            MATCH (center:Entity {uuid: $uuid})-[e:EVENT*1..3]-(other:Entity)
            WITH center, other, last(e) AS lastEv, size(e) AS hops
            RETURN hops,
                   coalesce(other.cmdLine, other.url, other.remoteAddress, other.uuid) AS connectedEntity,
                   labels(other) AS labels,
                   lastEv.type AS eventType,
                   lastEv.timestamp AS ts
            ORDER BY hops ASC, ts ASC LIMIT 100
        """,
        "params": ["uuid"]
    },
    "18": {
        "name": "Noise profile: top high-volume (subject, eventType, object) pairs",
        "cypher": """
            MATCH (s:Entity)-[e:EVENT]->(o:Entity)
            WITH s.uuid AS subject, coalesce(s.cmdLine, s.prop_path, 'N/A') AS process,
                 e.type AS eventType, o.uuid AS object,
                 coalesce(o.url, e.path, o.remoteAddress, 'N/A') AS target,
                 count(e) AS cnt
            RETURN subject, process, eventType, object, target, cnt
            ORDER BY cnt DESC LIMIT 25
        """
    },
    "19": {
        "name": "ML: Top ML-flagged anomalous entities (run predict_threats.py first)",
        "cypher": """
            MATCH (s:Entity)
            WHERE s.mlAnomaly = 1
            OPTIONAL MATCH (s)-[e:EVENT]->(o:Entity)
            RETURN s.uuid AS uuid, s.mlAnomalyScore AS anomalyScore,
                   coalesce(s.cmdLine, s.prop_path, s.url, 'N/A') AS entityDetail,
                   e.type AS eventType,
                   coalesce(o.url, e.path, o.remoteAddress + ':' + toString(o.remotePort), o.uuid) AS target
            ORDER BY s.mlAnomalyScore DESC, e.timestamp ASC LIMIT 100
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
    parser.add_argument("--query",    default=None, help="Run a pre-built query number (1-19) and exit")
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
