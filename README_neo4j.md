# DARPA Theia Telemetry → Neo4j, Power BI & Unsupervised ML Guide

## Overview

This project loads the **DARPA TC Engagement 5 Theia** dataset (CDM v20 Avro format)
into **Neo4j** for provenance graph analysis, APT threat hunting, **Power BI** dashboards,
and **unsupervised anomaly detection** (`Isolation Forest + Local Outlier Factor + One-Class SVM`).

### Files

| File | Purpose |
|---|---|
| `setup_neo4j.py` | Download & start Neo4j 4.4 Community Edition (portable JDK 11 + Neo4j in `C:\neo4j_theia`) |
| `theia_to_neo4j.py` | Load DARPA Theia Avro chunks from `./DARPA_TC/` (`fastavro` + `UNWIND` batching + `--clear`) |
| `theia_explore.py` | Interactive & CLI query explorer with 19 pre-built Cypher + APT + ML queries |
| `export_powerbi.py` | Export Power BI star-schema CSVs + `ml_entity_features.csv` (`powerbi_export/`) |
| `train_model.py` | Train unsupervised anomaly ensemble (`models/darpa_anomaly_model.joblib`, `ml_anomaly_scores.csv`) |
| `predict_threats.py` | Score Neo4j `:Entity` nodes and write `mlAnomalyScore` / `mlAnomaly` back to the graph |
| `data.py` | Quick Avro record preview & stats (standalone, no Neo4j needed) |

---

## Step 0 — Install Dependencies & Place DARPA TC E5 Data

```powershell
pip install -r requirements.txt
```

Download the **DARPA TC Engagement 5 Theia** files from the official DARPA TC Google Drive linked in [darpa-i2o/Transparent-Computing](https://github.com/darpa-i2o/Transparent-Computing) (`https://drive.google.com/drive/folders/1okt4AYElyBohW4XiOBqmsvjwXsnUjLVf`) into `./DARPA_TC/`:
- **Recommended:** `ta1-theia-1-e5-official-2.bin.*.gz` chunks (e.g. `ta1-theia-1-e5-official-2.bin.9.gz`, `ta1-theia-1-e5-official-2.bin.23.gz`, or `.bin.28.gz`–`.bin.31.gz` for the `05/15` attack window), which have full `Subject` / `FileObject` / `NetFlowObject` diversity. *(Earlier `official-1.bin.1.gz`/`.bin.2.gz` chunks are mostly startup write-loop noise.)*
- **Optional (for evaluation metrics):** `starc` ground-truth annotation file(s) in `./DARPA_TC/` (pass via `--ground-truth PATH` to `export_powerbi.py`).

---

## Step 1 — Start Neo4j

```powershell
python setup_neo4j.py
```

- Bolt: `bolt://localhost:7687` (auth disabled)
- Browser: `http://localhost:7474`

*(Mac/Linux users can run Docker instead: `docker run --name neo4j-theia -p 7474:7474 -p 7687:7687 -e NEO4J_AUTH=none -e NEO4J_dbms_memory_heap_max__size=4G neo4j:4.4`)*

---

## Step 2 — Load the Data

`theia_to_neo4j.py` automatically discovers all `.bin*.gz` chunks in `./DARPA_TC/` and loads them in natural order:

```powershell
python theia_to_neo4j.py --clear --per-file-limit 1000000
# Or load full chunks (loop collapsing enabled by default at threshold 3):
# python theia_to_neo4j.py --clear
```

**Options:**
```
--file              Path to a single .bin*.gz file (default: auto-discovers ./DARPA_TC/*.bin*.gz)
--all               Load all .bin* chunks in ./DARPA_TC/ in order
--uri               Neo4j URI               (default: bolt://localhost:7687)
--user              Neo4j username          (default: neo4j)
--password          Neo4j password          (default: neo4j)
--batch             Records per transaction (default: 2000)
--limit             Max records across files
--per-file-limit    Max records to read from each chunk (e.g. 1000000)
--collapse-loops    Collapse repetitive (sub, type, obj) polling loops after N edges (default: 3, 0=off)
--include-official1 Also load earlier official-1 chunks when official-2 chunks exist
--clear             Clear existing Neo4j graph before loading
```

---

## Step 3 — Explore in Neo4j Browser or CLI Explorer

```powershell
python theia_explore.py
# Or run non-interactively:
python theia_explore.py --query 1
python theia_explore.py --query 14
python theia_explore.py --query 17 --uuid <ENTITY_UUID>
```

### Pre-built queries:

| # | Query |
|---|---|
| 1 | Graph summary — node and edge counts |
| 2 | Top 20 most active entities (by outgoing event count) |
| 3 | All distinct event types and their counts |
| 4 | Most recent 50 events (by timestamp) |
| 5 | File write events (write syscall, ordered by size) |
| 6 | Execute/fork/clone events (process spawning) |
| 7 | Network-related events (connect/send/recv) |
| 8 | All events for a specific entity UUID |
| 9 | Entity connectivity — nodes with most connections |
| 10 | Export event subgraph to JSON (`subgraph_export.json`) |
| 11 | Events between the same two nodes (repeated interactions) |
| 12 | Labeled node details (`Subject`/`FileObject`/`NetFlowObject`) |
| 13 | Timeline: event counts per second (activity heatmap) |
| 14 | APT: Sensitive file access (`/etc/passwd`, `/etc/shadow`, `.ssh`, `/root`) |
| 15 | APT: Suspicious shell / tool execution (`bash`, `python`, `curl`, `wget`, `nc`) |
| 16 | APT: Potential data exfiltration (file read + outbound network) |
| 17 | APT: Causal neighborhood trace (1..3 hops around an entity UUID) |
| 18 | Noise profile: top high-volume `(subject, eventType, object)` pairs |
| 19 | ML: Top ML-flagged anomalous entities (`mlAnomaly = 1`) |

---

## Step 4 — Export for Power BI & ML Features

```powershell
python export_powerbi.py --exclude-bulk-noise
```

Generates CSVs in `powerbi_export/`:
- `dim_entities.csv`
- `agg_entity_interactions.csv`
- `agg_event_timeline.csv`
- `fact_events.csv`
- `apt_alerts.csv`
- `ml_entity_features.csv`

---

## Step 5 — Train Unsupervised ML & Write Scores Back to Neo4j

```powershell
python train_model.py
python predict_threats.py --out-csv powerbi_export/ml_live_scores.csv
python theia_explore.py --query 19
```

Saves `models/darpa_anomaly_model.joblib`, `powerbi_export/ml_anomaly_scores.csv`, `powerbi_export/ml_model_summary.csv`, and `powerbi_export/ml_data_balance.csv`.

---

## Graph Schema

```
(:Subject)-[:EVENT {type, timestamp, names, size, path}]->(:FileObject)
(:Subject)-[:EVENT {type, timestamp, names}]->(:NetFlowObject)
(:Subject)-[:EVENT {type, timestamp}]->(:Subject)
(:Subject)-[:DEPENDS_ON]->(:Subject)
```

### Node properties

| Label | Key properties |
|---|---|
| `Subject` | `uuid`, `type`, `cid` (PID), `cmdLine`, `prop_path`, `hostId`, `mlAnomalyScore`, `mlAnomaly` |
| `FileObject` | `uuid`, `url` (path), `fileDescriptor`, `hostId` |
| `NetFlowObject` | `uuid`, `localAddress`, `localPort`, `remoteAddress`, `remotePort` |
| `IpcObject` | `uuid`, `type` |
| `Host` | `uuid`, `hostName`, `osDetails` |
| `Principal` | `uuid`, `userId`, `groupIds` |
