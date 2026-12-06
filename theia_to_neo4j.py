"""
theia_to_neo4j.py
=================
Loads DARPA TC Engagement 5 Theia provenance datasets (CDM20 Avro format)
into Neo4j using fastavro (when available) and grouped UNWIND batching.

Usage:
    python theia_to_neo4j.py [--file PATH_TO_.bin.gz] [--all] [--clear]
                             [--limit N] [--batch 2000] [--collapse-loops 3]
                             [--include-official1]

Node labels created:
    Entity (base label), Host, Principal, Subject, FileObject, NetFlowObject,
    IpcObject, MemoryObject, RegistryKeyObject, PacketSocketObject,
    SrcSinkObject, ProvenanceTagNode, UnknownProvenanceNode, TimeMarker, EndMarker

Relationship types created:
    EVENT, EVENT2, DEPENDS_ON
"""

import os
import re
import sys
import glob
import gzip
import time
import argparse
from collections import defaultdict, Counter

try:
    import fastavro
    HAS_FASTAVRO = True
except ImportError:
    HAS_FASTAVRO = False
    from avro.datafile import DataFileReader
    from avro.io import DatumReader

from neo4j import GraphDatabase

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
BASE_DIR       = os.path.dirname(os.path.abspath(__file__))
DARPA_DIR      = os.path.join(BASE_DIR, "DARPA_TC")
DEFAULT_URI    = os.environ.get("NEO4J_URI",  "bolt://localhost:7687")
DEFAULT_USER   = os.environ.get("NEO4J_USER", "neo4j")
DEFAULT_PASS   = os.environ.get("NEO4J_PASS", "neo4j")
BATCH_SIZE     = 2000
PROGRESS_EVERY = 50_000

INDEXES = [
    "CREATE INDEX entity_uuid       IF NOT EXISTS FOR (n:Entity)                ON (n.uuid)",
    "CREATE INDEX subject_uuid      IF NOT EXISTS FOR (n:Subject)               ON (n.uuid)",
    "CREATE INDEX fileobj_uuid      IF NOT EXISTS FOR (n:FileObject)            ON (n.uuid)",
    "CREATE INDEX netflow_uuid      IF NOT EXISTS FOR (n:NetFlowObject)         ON (n.uuid)",
    "CREATE INDEX ipc_uuid          IF NOT EXISTS FOR (n:IpcObject)             ON (n.uuid)",
    "CREATE INDEX mem_uuid          IF NOT EXISTS FOR (n:MemoryObject)          ON (n.uuid)",
    "CREATE INDEX reg_uuid          IF NOT EXISTS FOR (n:RegistryKeyObject)     ON (n.uuid)",
    "CREATE INDEX srcsink_uuid      IF NOT EXISTS FOR (n:SrcSinkObject)         ON (n.uuid)",
    "CREATE INDEX pktSocket_uuid    IF NOT EXISTS FOR (n:PacketSocketObject)    ON (n.uuid)",
    "CREATE INDEX provtag_uuid      IF NOT EXISTS FOR (n:ProvenanceTagNode)     ON (n.uuid)",
    "CREATE INDEX unknprov_uuid     IF NOT EXISTS FOR (n:UnknownProvenanceNode) ON (n.uuid)",
    "CREATE INDEX host_uuid         IF NOT EXISTS FOR (n:Host)                  ON (n.uuid)",
    "CREATE INDEX principal_uuid    IF NOT EXISTS FOR (n:Principal)             ON (n.uuid)",
]

ENTITY_NODE_SPECS = {
    "Host":                  (),
    "Principal":             (),
    "Subject":               ("hostId", "source"),
    "FileObject":            ("hostId",),
    "NetFlowObject":         ("hostId",),
    "IpcObject":             (),
    "MemoryObject":          (),
    "RegistryKeyObject":     (),
    "PacketSocketObject":    (),
    "SrcSinkObject":         (),
    "ProvenanceTagNode":     (),
    "UnknownProvenanceNode": (),
    "TimeMarker":            (),
}

SUPPORTED_TYPES = set(ENTITY_NODE_SPECS) | {"EndMarker", "UnitDependency", "Event"}

TYPE_MAP = {
    "HOST":                   "Host",
    "PRINCIPAL":              "Principal",
    "SUBJECT":                "Subject",
    "FILEOBJECT":             "FileObject",
    "NETFLOWOBJECT":          "NetFlowObject",
    "IPCOBJECT":              "IpcObject",
    "MEMORYOBJECT":           "MemoryObject",
    "REGISTRYKEYOBJECT":      "RegistryKeyObject",
    "PACKETSOCKETOBJECT":     "PacketSocketObject",
    "SRCSINKOBJECT":          "SrcSinkObject",
    "PROVENANCETAGNODE":      "ProvenanceTagNode",
    "UNKNOWNPROVENANCENODE":  "UnknownProvenanceNode",
    "TIMEMARKER":             "TimeMarker",
    "ENDMARKER":              "EndMarker",
    "UNITDEPENDENCY":         "UnitDependency",
    "EVENT":                  "Event",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _natural_chunk_key(path: str):
    name = os.path.basename(path)
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", name)]


def discover_darpa_files(darpa_dir: str, include_official1: bool = False):
    """Find DARPA Theia .bin*.gz (or .bin*) files sorted in natural chunk order."""
    gz_files = glob.glob(os.path.join(darpa_dir, "*.bin*.gz"))
    raw_files = [p for p in glob.glob(os.path.join(darpa_dir, "*.bin*")) if not p.endswith(".gz")]
    gz_bases = {p[:-3] for p in gz_files}
    combined = gz_files + [p for p in raw_files if p not in gz_bases]
    theia_only = [p for p in combined if "theia" in os.path.basename(p).lower()]
    candidates = theia_only or combined
    official2 = [p for p in candidates if "official-2" in os.path.basename(p).lower()]
    if official2 and not include_official1:
        candidates = official2
    return sorted(
        candidates,
        key=lambda p: (0 if "official-2" in os.path.basename(p).lower() else 1, _natural_chunk_key(p)),
    )


def uuid_to_hex(val):
    if val is None:
        return None
    if isinstance(val, (bytes, bytearray)):
        return val.hex()
    return str(val)


def _safe_val(v):
    if v is None:
        return None
    if isinstance(v, (bytes, bytearray)):
        return v.hex()
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float, str)):
        return v
    if isinstance(v, dict):
        return str({k2: _safe_val(v2) for k2, v2 in v.items() if v2 is not None})[:500]
    if isinstance(v, list):
        items = [_safe_val(x) for x in v if x is not None]
        if all(isinstance(x, str) for x in items):
            return items
        return [str(x) for x in items]
    return str(v)[:500]


def clean_props(d: dict, keep_keys=None) -> dict:
    out = {}
    for k, v in d.items():
        if keep_keys and k not in keep_keys:
            continue
        if v is None:
            continue
        if isinstance(v, dict):
            for sk, sv in v.items():
                safe = _safe_val(sv)
                if safe is not None:
                    out[f"prop_{sk}"] = safe
        else:
            safe = _safe_val(v)
            if safe is not None:
                out[k] = safe
    return out


def resolve_type(rec_type: str) -> str:
    raw = rec_type.replace("RECORD_", "").upper().replace("_", "")
    return TYPE_MAP.get(raw, raw)


def _build_entity_row(inner_type, datum, meta):
    default_uuid = b"\x00" * 16 if inner_type == "TimeMarker" else None
    uid = uuid_to_hex(datum.get("uuid", default_uuid))
    if not uid:
        return None
    props = clean_props(datum)
    for field in ENTITY_NODE_SPECS[inner_type]:
        val = meta.get(field)
        if field == "hostId":
            val = uuid_to_hex(val)
        if val is not None:
            props[field] = val
    return {"uuid": uid, "props": props}


def _build_event_rows(datum, meta):
    subject_uuid = uuid_to_hex(datum.get("subject"))
    obj_uuid     = uuid_to_hex(datum.get("predicateObject"))
    obj2_uuid    = uuid_to_hex(datum.get("predicateObject2"))
    if not subject_uuid or not obj_uuid:
        return None, None

    props = {
        "uuid":      uuid_to_hex(datum.get("uuid")),
        "type":      datum.get("type"),
        "sequence":  datum.get("sequence"),
        "threadId":  datum.get("threadId"),
        "timestamp": datum.get("timestampNanos"),
        "names":     datum.get("names") or [],
        "size":      datum.get("size"),
        "location":  datum.get("location"),
        "path":      datum.get("predicateObjectPath"),
        "path2":     datum.get("predicateObject2Path"),
        "hostId":    uuid_to_hex(meta.get("hostId")),
        "source":    meta.get("source"),
        "count":     1,
    }
    props = {k: v for k, v in props.items() if v is not None}

    ev1 = {"sub": subject_uuid, "obj": obj_uuid, "props": props}
    ev2 = None
    if obj2_uuid and obj2_uuid != "0" * 32:
        ev2 = {"sub": subject_uuid, "obj2": obj2_uuid, "props": props}
    return ev1, ev2


def iter_avro_records(file_obj):
    if HAS_FASTAVRO:
        for rec in fastavro.reader(file_obj):
            yield rec
    else:
        reader = DataFileReader(file_obj, DatumReader())
        try:
            for rec in reader:
                yield rec
        finally:
            reader.close()


def create_indexes(session):
    print("[->] Creating indexes...")
    for idx in INDEXES:
        session.run(idx)
    print("[OK] Indexes ready.")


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


def _flush_collapsed_events(session, collapsed_agg: dict, batch_size: int, stats: Counter):
    """Flush loop-collapsed summary :EVENT edges preserving total count and byte volume."""
    if not collapsed_agg:
        return
    rows = []
    for (sub, ev_type, obj), info in collapsed_agg.items():
        props = {
            "type": ev_type,
            "count": info["count"],
            "collapsed": True,
            "timestamp": info["last_ts"],
            "firstTimestamp": info["first_ts"],
            "size": info["size"],
        }
        if info.get("path"):
            props["path"] = info["path"]
        if info.get("hostId"):
            props["hostId"] = info["hostId"]
        rows.append({"sub": sub, "obj": obj, "props": props})
        if len(rows) >= batch_size:
            with session.begin_transaction() as tx:
                tx.run(
                    "UNWIND $rows AS row "
                    "MERGE (s:Entity {uuid: row.sub}) "
                    "MERGE (o:Entity {uuid: row.obj}) "
                    "CREATE (s)-[e:EVENT]->(o) SET e = row.props",
                    rows=rows,
                )
                tx.commit()
            stats["CollapsedEdge"] += len(rows)
            rows = []
    if rows:
        with session.begin_transaction() as tx:
            tx.run(
                "UNWIND $rows AS row "
                "MERGE (s:Entity {uuid: row.sub}) "
                "MERGE (o:Entity {uuid: row.obj}) "
                "CREATE (s)-[e:EVENT]->(o) SET e = row.props",
                rows=rows,
            )
            tx.commit()
        stats["CollapsedEdge"] += len(rows)


def flush_batch(session, batch, stats, errors, collapse_loops: int = 0, pair_counts=None, collapsed_agg=None):
    if not batch:
        return

    grouped_nodes = defaultdict(list)
    end_markers = []
    unit_deps = []
    events1 = []
    events2 = []

    for inner_type, datum, meta in batch:
        if inner_type in ENTITY_NODE_SPECS:
            row = _build_entity_row(inner_type, datum, meta)
            if row:
                grouped_nodes[inner_type].append(row)
        elif inner_type == "EndMarker":
            end_markers.append(clean_props(datum))
        elif inner_type == "UnitDependency":
            unit = uuid_to_hex(datum.get("unit"))
            dep = uuid_to_hex(datum.get("dependentUnit"))
            if unit and dep:
                unit_deps.append({"unit": unit, "dep": dep})
        elif inner_type == "Event":
            ev1, ev2 = _build_event_rows(datum, meta)
            if ev1:
                if collapse_loops and collapse_loops > 0 and pair_counts is not None and collapsed_agg is not None:
                    key = (ev1["sub"], ev1["props"].get("type", ""), ev1["obj"])
                    pair_counts[key] += 1
                    if pair_counts[key] <= collapse_loops:
                        events1.append(ev1)
                    else:
                        agg = collapsed_agg.get(key)
                        sz = int(ev1["props"].get("size") or 0)
                        ts = ev1["props"].get("timestamp")
                        if agg is None:
                            collapsed_agg[key] = {
                                "count": 1,
                                "size": sz,
                                "first_ts": ts,
                                "last_ts": ts,
                                "path": ev1["props"].get("path"),
                                "hostId": ev1["props"].get("hostId"),
                            }
                        else:
                            agg["count"] += 1
                            agg["size"] += sz
                            if ts:
                                if agg["first_ts"] is None or ts < agg["first_ts"]:
                                    agg["first_ts"] = ts
                                if agg["last_ts"] is None or ts > agg["last_ts"]:
                                    agg["last_ts"] = ts
                        stats["CollapsedRawEvents"] += 1
                else:
                    events1.append(ev1)
            if ev2:
                events2.append(ev2)

    with session.begin_transaction() as tx:
        for label, rows in grouped_nodes.items():
            try:
                tx.run(
                    f"UNWIND $rows AS row MERGE (n:Entity {{uuid: row.uuid}}) SET n:{label}, n += row.props",
                    rows=rows,
                )
                stats[label] += len(rows)
            except Exception as e:
                errors[label] += len(rows)
                print(f"  [WARN] {label} batch write error: {e}")

        if end_markers:
            tx.run("UNWIND $rows AS props CREATE (n:EndMarker) SET n += props", rows=end_markers)
            stats["EndMarker"] += len(end_markers)

        if unit_deps:
            tx.run(
                "UNWIND $rows AS row MERGE (a:Entity {uuid: row.unit}) MERGE (b:Entity {uuid: row.dep}) MERGE (a)-[:DEPENDS_ON]->(b)",
                rows=unit_deps,
            )
            stats["UnitDependency"] += len(unit_deps)

        if events1:
            tx.run(
                "UNWIND $rows AS row "
                "MERGE (s:Entity {uuid: row.sub}) "
                "MERGE (o:Entity {uuid: row.obj}) "
                "CREATE (s)-[e:EVENT]->(o) SET e = row.props "
                "FOREACH (_ IN CASE WHEN row.props.path IS NOT NULL THEN [1] ELSE [] END | "
                "  SET o.url = coalesce(o.url, row.props.path))",
                rows=events1,
            )
            stats["Event"] += len(events1)

        if events2:
            tx.run(
                "UNWIND $rows AS row "
                "MERGE (s:Entity {uuid: row.sub}) "
                "MERGE (o:Entity {uuid: row.obj2}) "
                "CREATE (s)-[e:EVENT2]->(o) SET e = row.props",
                rows=events2,
            )

        tx.commit()


def load_files(driver, avro_paths: list, batch_size: int, limit: int = None, per_file_limit: int = None, clear_first: bool = False, collapse_loops: int = 3):
    if clear_first:
        clear_database(driver)
    else:
        with driver.session() as session:
            existing = session.run("MATCH ()-[e:EVENT]->() RETURN count(e) AS cnt LIMIT 1").single()
            if existing and existing["cnt"] > 0:
                print(f"[WARN] Database already contains {existing['cnt']:,} :EVENT edges.")
                print("       Re-loading without --clear will duplicate :EVENT edges.")

    with driver.session() as session:
        create_indexes(session)

    stats = Counter()
    errors = Counter()
    pair_counts = defaultdict(int)
    collapsed_agg = {}
    t0 = time.time()
    total = 0

    print(f"[->] Reader: {'fastavro' if HAS_FASTAVRO else 'avro-python3'} | Batch size: {batch_size} | Loop collapse threshold: {collapse_loops}")
    for avro_path in avro_paths:
        if limit and total >= limit:
            break
        print(f"\n[->] Loading: {avro_path}")
        open_fn = gzip.open if avro_path.endswith(".gz") else open
        batch = []
        file_records = 0
        with driver.session() as session:
            with open_fn(avro_path, "rb") as f:
                for record in iter_avro_records(f):
                    if (limit and total >= limit) or (per_file_limit and file_records >= per_file_limit):
                        break
                    total += 1
                    file_records += 1
                    rec_type = record.get("type", "")
                    datum = record.get("datum") or {}
                    inner_type = resolve_type(rec_type)
                    if inner_type not in SUPPORTED_TYPES:
                        continue
                    batch.append((inner_type, datum, record))
                    if len(batch) >= batch_size:
                        flush_batch(session, batch, stats, errors, collapse_loops, pair_counts, collapsed_agg)
                        batch = []
                    if total % PROGRESS_EVERY == 0:
                        elapsed = time.time() - t0
                        node_cnt = sum(v for k, v in stats.items() if k not in ("Event", "CollapsedEdge", "CollapsedRawEvents"))
                        print(
                            f"  {total:>10,} records | {elapsed:6.1f}s"
                            f" | nodes: {node_cnt:,} | events: {stats.get('Event', 0):,}"
                            f" | collapsed: {stats.get('CollapsedRawEvents', 0):,}"
                        )
                flush_batch(session, batch, stats, errors, collapse_loops, pair_counts, collapsed_agg)
            if collapsed_agg:
                _flush_collapsed_events(session, collapsed_agg, batch_size, stats)
                collapsed_agg.clear()

    elapsed = time.time() - t0
    node_cnt = sum(v for k, v in stats.items() if k != "Event")
    event_cnt = stats.get("Event", 0)
    print(f"\n=== LOAD COMPLETE in {elapsed:.1f}s ===")
    print(f"  Total records written : {sum(stats.values()):,}")
    print(f"  Node records          : {node_cnt:,}")
    print(f"  Event edges           : {event_cnt:,}")
    for k, v in sorted(stats.items(), key=lambda x: -x[1]):
        print(f"  {k:<30} {v:>10,}")


def main():
    parser = argparse.ArgumentParser(description="Load DARPA Theia CDM20 Avro into Neo4j")
    parser.add_argument("--file",     default=None, help="Path to a single .bin*.gz Avro file")
    parser.add_argument("--all",      action="store_true", help="Load all .bin* chunks in ./DARPA_TC/ in order")
    parser.add_argument("--uri",      default=DEFAULT_URI)
    parser.add_argument("--user",     default=DEFAULT_USER)
    parser.add_argument("--password", default=DEFAULT_PASS)
    parser.add_argument("--batch",    type=int, default=BATCH_SIZE)
    parser.add_argument("--limit",    type=int, default=None, help="Max total records across files")
    parser.add_argument("--per-file-limit", type=int, default=None, help="Max records to read from each file")
    parser.add_argument("--clear",    action="store_true", help="Clear existing Neo4j graph before loading")
    parser.add_argument("--collapse-loops", type=int, default=3,
                        help="Max identical (subject,type,object) edges before collapsing repeats into a summary edge (0=off)")
    parser.add_argument("--include-official1", action="store_true",
                        help="Include earlier official-1 noise chunks even when official-2 chunks exist")
    args = parser.parse_args()

    if args.file:
        files = [args.file]
    else:
        files = discover_darpa_files(DARPA_DIR, include_official1=args.include_official1)
        if not files:
            print(f"[FAIL] No DARPA .bin*.gz files found in {DARPA_DIR}")
            print("       Download DARPA TC E5 Theia files from Google Drive into ./DARPA_TC/ and retry.")
            sys.exit(1)
        if not args.all and len(files) > 1:
            print(f"[INFO] Found {len(files)} prioritized DARPA chunks in ./DARPA_TC/; loading all in order:")
            for p in files:
                print(f"       - {os.path.basename(p)}")

    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    try:
        driver.verify_connectivity()
        print(f"[OK] Connected to Neo4j at {args.uri}")
    except Exception as e:
        print(f"[FAIL] Cannot connect to Neo4j: {e}")
        print("       Run setup_neo4j.py first.")
        sys.exit(1)

    load_files(driver, files, args.batch, args.limit, per_file_limit=args.per_file_limit, clear_first=args.clear, collapse_loops=args.collapse_loops)
    driver.close()


if __name__ == "__main__":
    main()
