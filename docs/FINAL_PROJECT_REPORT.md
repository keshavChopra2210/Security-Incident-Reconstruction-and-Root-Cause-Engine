# Final Project Technical Report & Architecture Reference

**Title:** AI-Assisted Security Incident Reconstruction and Root Cause Analysis Engine Using Temporal Event Graphs  
**Institution:** School of Computer Science, University of Petroleum & Energy Studies (UPES), Dehradun  
**Team:** Siya Chauhan, Vishesh Kumar Duggal, Mudit Singh Bora, Keshav Chopra  
**Guide:** Prof. N. Prasanthi Kumari

---

## 1. End-to-End Methodology Alignment (Synopsis & PPT → Implementation)

Every requirement specified across the Project Synopsis PPT, SRS, and Mid-Term Report has been implemented and verified:

| Proposed Module / Requirement | Implemented Component | Verification |
|---|---|---|
| Polymorphic ingestion (`Sysmon`, `Auditd`, `Theia`, `UNSW-NB15`) | `SysmonParser.java`, `AuditdParser.java`, `TheiaParser.java`, `UnswNb15Parser.java` | `ParsersTest.java` |
| Standardized JSON schema `(timestamp, subject, relationship, object, metadata)` | `NormalizedEvent.java` | `ParsersTest.java`, `EndToEndApiTests.java` |
| Cryptographic SHA-256 Merkle Tree + $O(\log N)$ inclusion proof | `MerkleTreeService.java`, `MerkleController.java` | `MerkleTreeServiceTest.java` |
| Neo4j AuraDB persistence via `MERGE` + Temporal Causality | `GraphStorageService.java` | `TestNeo4j.java`, `EndToEndApiTests.java` |
| Unsupervised Isolation Forest (`Scikit-Learn`, `Pandas`) | `ml-service/train_isolation_forest.py`, `ml-service/app.py`, `AnomalyScoringClient.java` | `ml-service/tests/test_ml_service.py` |
| Comparative Benchmark vs. Rule-Based SIEM | `evaluation_metrics.json` evaluated on 82,332 `UNSW_NB15_testing-set.csv` records | Recharts visualization in `MlAnalyticsView.tsx` |
| Heuristic Backward DFS ($T_{\text{parent}} \le T_{\text{child}} \le T_{\text{parent}}+\Delta t$) | `RootCauseAnalysisService.java` | `RootCauseAnalysisServiceTest.java` |
| MITRE ATT&CK Automated Mapping & AI Copilot | `MitreAttackMapper.java`, `CopilotBriefingDto` | `EndToEndApiTests.java`, `InspectorAndRootCausePanel.tsx` |
| Interactive React + Cytoscape.js Dashboard + Temporal Playback Slider | `frontend/src/components/CytoscapeGraphCanvas.tsx` & sibling views | `forensicHelpers.test.ts` & Vite `tsc -b && vite build` |

---

## 2. Mathematical Formulations Implemented

### 2.1 Cryptographic Merkle Chaining
Each `NormalizedEvent` $E$ is serialized deterministically via Jackson into canonical JSON and hashed using SHA-256:
$$H_{\text{leaf}} = \text{SHA256}(\text{JSON}(E)), \quad H_{\text{parent}} = \text{SHA256}(H_{\text{left}} \parallel H_{\text{right}})$$
Any alteration to a historical event leaf causes its recomputed root $H'_{\text{root}}$ to diverge from the anchored root $H_{\text{root}}$, which is demonstrated interactively in the **Merkle Integrity Ledger** view (`Simulate Log Tampering`).

### 2.2 Unsupervised Isolation Forest Scoring
1. **Flow-Level Model:** Trained purely on $56{,}000$ normal flows (`label == 0`) from `UNSW_NB15_training-set.csv` using `RobustScaler` + `IsolationForest(n_estimators=200, max_samples=512, contamination=0.08)`.
2. **Topological Graph Model (SRS §2.1):** Evaluates structural feature vector:
   $$V = [\log(1 + \text{in\_degree}),\; \log(1 + \text{out\_degree}),\; \text{process\_rarity},\; \text{port\_rarity},\; \log(1 + \text{burst}),\; \log(1 + \text{bytes})]$$
3. **Score Calibration:** Raw decision scores $s(x)$ are mapped into bounded edge weights $W \in [0.0, 1.0]$ via calibrated logistic normalization anchored at the 10th-percentile normal validation quantile $\tau_{\text{raw}}$:
   $$W(x) = \frac{1}{1 + e^{k \cdot (s(x) - \tau_{\text{raw}})}}$$

### 2.3 Temporal Causality & Backward DFS Traversal
Starting from a terminal alert node $N_{\text{alert}}$, `RootCauseAnalysisService` traverses incoming edges $e_{\text{prev}} \to e_{\text{curr}}$ backwards:
- **Noise Pruning:** Edges with $W < \tau$ (default $\tau = 0.55$) are pruned before expansion.
- **Temporal Invariant:** $T(e_{\text{prev}}) \le T(e_{\text{curr}})$ and $T(e_{\text{curr}}) - T(e_{\text{prev}}) \le \Delta t$.
- **Heuristic Prioritization:** Outgoing/incoming parent branches are explored in descending order of anomaly weight $W$, ranking Patient Zero candidates by composite path confidence.

---

## 3. Live Demonstration Script for Final Evaluation

1. Launch all 3 tiers cleanly using `.\start_all.ps1` and open `http://localhost:5173`.
2. **Graph & Temporal Playback Tab:** Click **Replay APT Intrusion**, drag or play the **Temporal Playback Slider** to show how normal traffic noise (`59.166.0.x`, `chrome.exe`) arrives alongside an external exploit (`185.220.101.4` → `outlook.exe` → `powershell.exe` → `lsass.exe` → `149.171.126.16` → `/opt/db/customer_dump.zip` → `198.51.100.77:4444`). Click the C2 node or incident to show **Backward DFS** isolating `185.220.101.4` as **Patient Zero** with MITRE ATT&CK kill-chain mapping and **Export** the HTML forensic report.
3. **Isolation Forest ML Benchmarks Tab:** Present the quantitative proof comparing our Unsupervised Isolation Forest (`83.99%` Precision, `85.33%` ROC-AUC, `15.97%` FPR) against static Rule-Based SIEM (`61.05%` Precision, `44.52%` FPR) on `82,332` real UNSW-NB15 test flows, then click **Re-Score Graph Edges via Python ML**.
4. **Merkle Integrity Ledger Tab:** Inspect a leaf's $O(\log N)$ inclusion proof, click **Simulate Log Tampering** to trigger immediate root mismatch detection, then click **Restore Ledger**.
5. **Live Telemetry Console Tab:** Stream real rows from `UNSW-NB15_1.csv` (`Stream UNSW-NB15`) or submit custom Windows Sysmon XML / Linux Auditd logs live into Neo4j AuraDB.
