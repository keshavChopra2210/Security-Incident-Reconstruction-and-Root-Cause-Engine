# OTRF APT29 Telemetry → Neo4j, Power BI & ML Setup Guide

## Overview

This project loads the **OTRF Security-Datasets APT29 Emulation (Day 1)** dataset
(MITRE ATT&CK Evaluations Round 2 — Windows Sysmon, Security, and PowerShell JSON telemetry)
into **Neo4j** for provenance graph analysis, APT threat hunting, **Power BI** dashboards, and **ML feature extraction**.

- **Reliable Official Source**: [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets/tree/master/datasets/compound/apt29)
- **Dataset**: `datasets/apt29/apt29_evals_day1_manual_2020-05-01225525.json` (`196,081` events across 4 hosts)

### Files

| File | Purpose |
|---|---|
| `download_data.py` | Download & extract the official OTRF APT29 Day 1 dataset into `datasets/apt29/` |
| `setup_neo4j.py` | Download & start Neo4j 4.4 Community Edition (portable JDK 11 + Neo4j in `C:\neo4j_theia`) |
| `theia_to_neo4j.py` | Load OTRF APT29 JSON telemetry into Neo4j (`UNWIND` batching + `--clear`) |
| `theia_explore.py` | Interactive & CLI query explorer with 19 pre-built Cypher + MITRE ATT&CK queries |
| `export_powerbi.py` | Export Power BI star-schema CSVs + `ml_process_features.csv` (`powerbi_export/`) |
| `train_model.py` | Train & evaluate supervised + unsupervised APT29 ML models (`models/`, `powerbi_export/ml_*.csv`) |
| `predict_threats.py` | Score all Neo4j `:Subject` nodes using the trained ML model and write `mlThreatProb` back to the graph |
| `data.py` | Quick JSON record preview & stats (standalone, no Neo4j needed) |

---

## Step 0 — Install Dependencies & Download Data (New Clones)

```powershell
pip install -r requirements.txt
python download_data.py
```

---

## Step 1 — Start Neo4j

```powershell
python setup_neo4j.py
```

- Bolt: `bolt://localhost:7687` (auth disabled)
- Browser: `http://localhost:7474`

---

## Step 2 — Load the APT29 Dataset

```powershell
python theia_to_neo4j.py --clear
```

**Options:**
```
--file     Path to APT29 JSON file (default: datasets\apt29\apt29_evals_day1_manual_2020-05-01225525.json)
--uri      Neo4j URI               (default: bolt://localhost:7687)
--user     Neo4j username          (default: neo4j)
--password Neo4j password          (default: neo4j)
--batch    Events per transaction  (default: 2000)
--limit    Max JSON lines to read  (useful for quick tests)
--clear    Clear existing Neo4j graph before loading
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

### Pre-built Queries:

| # | Query |
|---|---|
| 1 | Graph summary — node and edge counts |
| 2 | Top 20 most active processes (by outgoing event count) |
| 3 | All distinct event types and their counts |
| 4 | Most recent 50 events (by timestamp) |
| 5 | File creation, deletion & timestomping events |
| 6 | Process execution chains (`EVENT_EXECUTE`) |
| 7 | Network connections & DNS queries |
| 8 | All events for a specific entity UUID |
| 9 | Entity connectivity — nodes with most connections |
| 10 | Export event subgraph to JSON (`subgraph_export.json`) |
| 11 | Repeated interactions between the same two nodes |
| 12 | Labeled node details (`Subject` / `FileObject` / `NetFlowObject` / `DomainObject`) |
| 13 | Timeline: event counts per minute across hosts |
| 14 | APT29: Credential access & injection (`CreateRemoteThread` / LSASS access) |
| 15 | APT29: Suspicious execution & masquerading (`.scr`, `ProgramData`, `PowerShell`, `Rundll32`) |
| 16 | APT29: Network-active suspicious processes (DNS + Network connections) |
| 17 | APT29: Causal neighborhood trace (1..3 hops around an entity UUID) |
| 18 | APT29: PowerShell ScriptBlock executions (`EventID 4104`) |
| 19 | ML: Top ML-flagged threat processes & actions (`mlPredicted = 1`) |

---

## Step 4 — Export for Power BI & ML Training

```powershell
python export_powerbi.py --exclude-bulk-noise
```

Generates 6 CSVs in `powerbi_export/`:
- `dim_entities.csv`
- `agg_entity_interactions.csv`
- `agg_event_timeline.csv`
- `fact_events.csv`
- `apt_alerts.csv`
- `ml_process_features.csv` *(per-process graph & behavioral features + `is_suspicious` label for ML training)*

---

## Step 5 — Train & Evaluate ML Models

```powershell
python train_model.py
```

Evaluates **Random Forest**, **Gradient Boosting**, **Logistic Regression**, and **Isolation Forest** via 5-fold stratified CV and saves:
- `models/apt29_best_model.joblib`
- `powerbi_export/ml_metrics.csv`
- `powerbi_export/ml_predictions.csv`
- `powerbi_export/ml_feature_importance.csv`

---

## Step 6 — Integrate ML Scores Back into Neo4j

```powershell
python predict_threats.py
python theia_explore.py --query 19
```

---

## Graph Schema

```
(:Subject)-[:EVENT {type, eventId, channel, timestamp, timestampUtc, hostName, path}]->(:Subject | :FileObject | :NetFlowObject | :DomainObject | :RegistryKeyObject | :IpcObject)
(:Principal)-[:EVENT {type: 'EVENT_LOGON', ...}]->(:Host)
```
