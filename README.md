# AI-Assisted Security Incident Reconstruction & Root Cause Analysis Engine Using Temporal Event Graphs

An end-to-end forensic investigation and causal reconstruction platform built for **B.Tech CSE (Cyber Security & Forensics / Data Science)** Major Project at **School of Computer Science, UPES Dehradun**.

- **Team:** Siya Chauhan · Vishesh Kumar Duggal · Mudit Singh Bora · Keshav Chopra
- **Mentor:** Prof. N. Prasanthi Kumari

---

## Architecture Overview

```text
  [ Windows Sysmon XML/JSON ]  [ Linux Auditd ]  [ DARPA Theia CDM20 ]  [ UNSW-NB15 Flows ]
               └──────────────────────┴───────────────────┴─────────────────────┘
                                                  │
                                                  ▼
                 ┌─────────────────────────────────────────────────────────────────┐
                 │  Phase 1: Spring Boot Ingestion & Cryptographic Ledger (:8080)  │
                 │  • Polymorphic LogParser Strategy (Sysmon, Auditd, Theia, UNSW) │
                 │  • SHA-256 Binary Merkle Tree (Leaf/Root + Inclusion Proofs)    │
                 └────────────────────────┬────────────────────────┬───────────────┘
                                          │                        │
                  Topological + Flow JSON ▼                        ▼ Cypher MERGE / CREATE
        ┌──────────────────────────────────────┐     ┌──────────────────────────────────┐
        │ Phase 3: Isolation Forest ML (:8000) │     │ Phase 2: Neo4j AuraDB Graph      │
        │ • Scikit-Learn Unsupervised Models   │────▶│ • Deduplicated :Entity Nodes     │
        │ • Anomaly Weight W in [0.0, 1.0]     │     │ • Timestamped, Hashed & Scored   │
        └──────────────────────────────────────┘     │   Causal Edges (MITRE ATT&CK)    │
                                                     └─────────────────┬────────────────┘
                                                                       │
                                                                       ▼
        ┌───────────────────────────────────────────────────────────────────────────────┐
        │ Phase 4: Backward DFS Root Cause Engine & React + Cytoscape.js UI (:5173)     │
        │ • Enforces Temporal Causality: T_parent <= T_child <= T_parent + deltaT       │
        │ • Prunes low-anomaly benign noise (W < tau), ranks Patient Zero candidates    │
        │ • Interactive Temporal Playback Slider, AI Forensic Copilot & HTML Reports    │
        └───────────────────────────────────────────────────────────────────────────────┘
```

---

## Key Features Implemented Across All 4 Phases

1. **Multi-Source Telemetry Parsers (Phase 1):**
   - [`SysmonParser.java`](src/main/java/com/forensic/ingestion/parser/SysmonParser.java): Real XML, JSON, and key-value Windows Sysmon parser supporting Event IDs `1` (Process Create), `3` (Network Connect), `10` (Process Injection), `11` (FileCreate), and `13` (RegistryEvent).
   - [`AuditdParser.java`](src/main/java/com/forensic/ingestion/parser/AuditdParser.java): Real Linux `auditd` syscall parser (`execve`, `open`, `openat`, `connect`, `write`, `unlink`) with nanosecond/epoch parsing from `msg=audit(epoch:serial)`.
   - [`TheiaParser.java`](src/main/java/com/forensic/ingestion/parser/TheiaParser.java): Full 430-line DARPA TC Engagement 5 CDM v20 JSON parser.
   - [`UnswNb15Parser.java`](src/main/java/com/forensic/ingestion/parser/UnswNb15Parser.java): 49-attribute UNSW-NB15 CSV parser extracting `srcip`, `dstip`, real epoch `Stime`, attack categories, and traffic features.
2. **Cryptographic Merkle Tree Tamper-Evidence (Phase 1.5):**
   - [`MerkleTreeService.java`](src/main/java/com/forensic/ingestion/service/MerkleTreeService.java): Pairwise SHA-256 binary Merkle ledger with $O(\log N)$ inclusion proof generation (`/api/v1/merkle/proof/{idx}`), full ledger verification, and interactive tamper simulation (`/api/v1/merkle/simulate-tamper`).
3. **Neo4j Temporal Provenance Graph (Phase 2):**
   - [`GraphStorageService.java`](src/main/java/com/forensic/ingestion/service/GraphStorageService.java): Connects to Neo4j AuraDB via parameterized Cypher `MERGE`/`CREATE` alongside a synchronized in-memory graph mirror for fast structural metrics and offline resilience.
4. **Unsupervised Isolation Forest Behavioral Scorer (Phase 3):**
   - [`ml-service/train_isolation_forest.py`](ml-service/train_isolation_forest.py) & [`ml-service/app.py`](ml-service/app.py): FastAPI microservice powered by two Scikit-Learn `IsolationForest` models:
     - **Flow Isolation Forest** fitted unsupervised strictly on `56,000` normal baseline flows from `UNSW_NB15_training-set.csv` and benchmarked against `82,332` test flows in `UNSW_NB15_testing-set.csv`.
     - **Topological Graph Structural Isolation Forest** operating on $V = [\text{in\_degree}, \text{out\_degree}, \text{process\_rarity}, \text{port\_rarity}, \text{temporal\_burst}, \text{log\_bytes}]$.
5. **Backward DFS Root Cause Analysis, MITRE ATT&CK Mapping & AI Copilot (Phase 4):**
   - [`RootCauseAnalysisService.java`](src/main/java/com/forensic/ingestion/service/RootCauseAnalysisService.java): Heuristic backward Depth-First Search from alert targets prioritizing high-anomaly edges ($W \ge \tau$), pruning benign noise, and strictly validating $T_{\text{parent}} \le T_{\text{child}} \le T_{\text{parent}} + \Delta t$ to rank **Patient Zero** candidates.
   - [`MitreAttackMapper.java`](src/main/java/com/forensic/ingestion/service/MitreAttackMapper.java): Maps reconstructed hops to MITRE ATT&CK Tactics & Techniques (`TA0043` through `TA0010`) and generates an **AI Forensic Copilot** incident briefing + downloadable HTML Forensic Report.
6. **React + Cytoscape.js Interactive SOC Dashboard (`frontend/`):**
   - Interactive provenance graph canvas (node classification, Patient Zero markers, causal path highlighting, layout switcher, search & anomaly filter).
   - **Temporal Playback Slider** for chronological attack replay.
   - **ML Benchmark Charts** (`recharts`) comparing Isolation Forest vs. Static Rule-Based SIEM.
   - **Merkle Integrity Verifier** & **Live Telemetry Ingestion Console**.

---

## Quantitative Benchmark Results (UNSW-NB15 Test Set: 82,332 Flows)

Trained **unsupervised solely on normal baseline traffic (`56,000` flows, zero attack labels during fit)** and evaluated against unseen test traffic (`45,332` attacks + `37,000` normal):

| Model | Precision | Recall | F1-Score | ROC-AUC | False Positive Rate (FPR) |
|---|---:|---:|---:|---:|---:|
| **Unsupervised Isolation Forest (Ours)** | **83.99%** | **68.40%** | **75.40%** | **85.33%** | **15.97%** |
| Static Rule-Based SIEM Baseline | 61.05% | 56.96% | 58.94% | 56.22% | 44.52% |

> **Key Outcome:** Reduces false positives by **~2.8×** (`44.52%` → `15.97%`) while improving precision by **+22.9 percentage points** over static threshold SIEM rules.

---

## Quick Start (Run Everything End-to-End)

### Prerequisites
- **Java 17+** (`.\gradlew.bat` included)
- **Python 3.10+** (`pip install -r ml-service/requirements.txt`)
- **Node.js 20+ LTS** (`npm install` inside `frontend/`)

### Option A: 1-Click Launch (Windows PowerShell)
```powershell
.\start_all.ps1
```
Opens all 3 services and launches the UI at **http://localhost:5173**! Run `.\stop_all.ps1` to cleanly terminate background processes.

### Option B: Start Services Individually
1. **Start Python Isolation Forest ML Service (`:8000`):**
   ```powershell
   # Optional: re-train models from UNSW-NB15 CSV datasets
   py ml-service/train_isolation_forest.py

   # Start FastAPI scoring API
   py ml-service/app.py
   ```
2. **Start Spring Boot Ingestion & Root Cause Engine (`:8080`):**
   ```powershell
   .\gradlew.bat bootRun
   ```
3. **Start React + Cytoscape.js Frontend (`:5173`):**
   ```powershell
   cd frontend
   npm.cmd run dev
   ```

---

## Running Automated Tests

- **Java Spring Boot Unit & API Integration Tests (JUnit 5 + MockMvc):**
  ```powershell
  .\gradlew.bat test
  ```
- **Python Isolation Forest ML & FastAPI Tests (`pytest`):**
  ```powershell
  py -m pytest ml-service/tests -v
  ```
- **Frontend Unit Tests & Production TypeScript Build:**
  ```powershell
  cd frontend
  npm.cmd run test
  npm.cmd run build
  ```

---

## Key REST Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/v1/logs/ingest` | Ingest a raw log (`UNSW_NB15`, `SYSMON`, `AUDITD`, `THEIA`), hash in Merkle tree, score via Isolation Forest, persist to Neo4j |
| `POST` | `/api/v1/demo/replay-apt` | Load blended multi-stage APT + UNSW-NB15 scenario |
| `POST` | `/api/v1/demo/replay-unsw` | Stream real rows from `UNSW-NB15_1.csv` |
| `GET` | `/api/v1/graph` | Fetch nodes & scored causal edges for Cytoscape.js |
| `GET` | `/api/v1/analysis/root-cause?targetNode=...` | Run temporal Backward DFS (`T_parent <= T_child <= T_parent + deltaT`) & generate AI Copilot briefing |
| `GET` | `/api/v1/analysis/ml-metrics` | Retrieve UNSW-NB15 Isolation Forest vs. SIEM benchmark metrics |
| `GET` | `/api/v1/merkle/status` | Inspect Merkle Root, verify all leaves, and audit ledger integrity |
| `POST` | `/api/v1/merkle/simulate-tamper` | Simulate log alteration to demonstrate cryptographic tamper detection |
| `POST` | `http://localhost:8000/score` | Direct Python Isolation Forest anomaly scoring endpoint |
