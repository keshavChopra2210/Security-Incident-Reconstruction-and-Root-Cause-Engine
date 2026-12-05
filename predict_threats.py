"""
predict_threats.py
==================
Integrates the trained APT29 ML model (models/apt29_best_model.joblib) back
into Neo4j by scoring all :Subject process nodes and writing their ML threat
probabilities and labels onto the graph:

    s.mlThreatProb  (float, 0.0 - 1.0)
    s.mlPredicted   (int, 0 or 1)
    s.mlModel       (str, e.g. 'Random Forest')

Usage:
    python predict_threats.py [--model models/apt29_best_model.joblib] [--threshold 0.5]
"""

import os
import sys
import argparse
import joblib
import pandas as pd
import sklearn.ensemble  # noqa: F401 - required before unpickling sklearn 1.9 models
import sklearn.linear_model  # noqa: F401
from neo4j import GraphDatabase

from train_model import engineer_features

DEFAULT_URI = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
DEFAULT_USER = os.environ.get("NEO4J_USER", "neo4j")
DEFAULT_PASS = os.environ.get("NEO4J_PASS", "neo4j")
DEFAULT_MODEL = os.path.join("models", "apt29_best_model.joblib")

SUBJECT_FEATURE_QUERY = """
MATCH (s:Subject)
OPTIONAL MATCH (s)-[e:EVENT]->(t:Entity)
WITH s,
     count(e) AS outgoing_events,
     sum(CASE WHEN e.type = 'EVENT_EXECUTE' THEN 1 ELSE 0 END) AS exec_child_count,
     sum(CASE WHEN e.type = 'EVENT_FILE_CREATE' THEN 1 ELSE 0 END) AS file_create_count,
     sum(CASE WHEN e.type = 'EVENT_FILE_DELETE' THEN 1 ELSE 0 END) AS file_delete_count,
     sum(CASE WHEN e.type = 'EVENT_IMAGE_LOAD' THEN 1 ELSE 0 END) AS image_load_count,
     sum(CASE WHEN e.type = 'EVENT_REGISTRY' THEN 1 ELSE 0 END) AS registry_count,
     sum(CASE WHEN e.type = 'EVENT_CONNECT' THEN 1 ELSE 0 END) AS net_connect_count,
     sum(CASE WHEN e.type = 'EVENT_DNS_QUERY' THEN 1 ELSE 0 END) AS dns_query_count,
     sum(CASE WHEN e.type = 'EVENT_CREATE_REMOTE_THREAD' THEN 1 ELSE 0 END) AS remote_thread_count,
     sum(CASE WHEN e.type = 'EVENT_PROCESS_ACCESS' THEN 1 ELSE 0 END) AS process_access_count,
     sum(CASE WHEN e.type = 'EVENT_PROCESS_ACCESS' AND toLower(coalesce(t.image, e.path, '')) CONTAINS 'lsass.exe' THEN 1 ELSE 0 END) AS lsass_access_count,
     sum(CASE WHEN e.type = 'EVENT_POWERSHELL' THEN 1 ELSE 0 END) AS powershell_count
CALL {
    WITH s
    MATCH ()-[inc:EVENT]->(s)
    RETURN count(inc) AS incoming_events
}
RETURN s.uuid AS process_uuid,
       coalesce(s.hostName, '') AS host_name,
       coalesce(s.image, '') AS image,
       coalesce(s.cmdLine, '') AS cmd_line,
       coalesce(s.user, '') AS user,
       outgoing_events, incoming_events,
       exec_child_count, file_create_count, file_delete_count,
       image_load_count, registry_count, net_connect_count, dns_query_count,
       remote_thread_count, process_access_count, lsass_access_count, powershell_count
"""


def score_and_write_back(driver, artifact: dict, threshold: float, out_csv: str = None):
    model_name = artifact["model_name"]
    feature_cols = artifact["features"]
    model = artifact["model"]

    with driver.session() as session:
        records = [dict(r) for r in session.run(SUBJECT_FEATURE_QUERY)]

    if not records:
        print("[WARN] No :Subject nodes found in Neo4j.")
        return

    df = pd.DataFrame(records)
    X = engineer_features(df)[feature_cols]
    probs = model.predict_proba(X.values)[:, 1]
    preds = (probs >= threshold).astype(int)

    updates = [
        {
            "uuid": row["process_uuid"],
            "prob": round(float(prob), 4),
            "pred": int(pred),
            "model": model_name,
        }
        for row, prob, pred in zip(records, probs, preds)
    ]

    with driver.session() as session:
        session.run(
            "UNWIND $rows AS row "
            "MATCH (s:Subject {uuid: row.uuid}) "
            "SET s.mlThreatProb = row.prob, "
            "    s.mlPredicted  = row.pred, "
            "    s.mlModel      = row.model",
            rows=updates,
        )

    flagged = int(preds.sum())
    print(f"[OK] Scored {len(updates):,} :Subject nodes in Neo4j using {model_name} (threshold={threshold}).")
    print(f"     ML-flagged suspicious processes: {flagged} ({flagged * 100 / len(updates):.1f}%)")

    df["ml_threat_prob"] = [round(float(p), 4) for p in probs]
    df["ml_predicted"] = preds
    df["ml_model"] = model_name
    top = df[df["ml_predicted"] == 1].sort_values("ml_threat_prob", ascending=False)
    if not top.empty:
        print("\nTop ML-Flagged Processes Written to Neo4j:")
        for _, r in top.head(15).iterrows():
            print(f"  {r['ml_threat_prob']:.4f} | {r['host_name']:<22} | {r['image']} | {str(r['cmd_line'])[:60]}")

    if out_csv:
        os.makedirs(os.path.dirname(out_csv) or ".", exist_ok=True)
        df.sort_values("ml_threat_prob", ascending=False).to_csv(out_csv, index=False)
        print(f"\n[OK] Saved live scores CSV: {out_csv}")


def main():
    parser = argparse.ArgumentParser(description="Score Neo4j :Subject nodes using trained APT29 ML model")
    parser.add_argument("--uri", default=DEFAULT_URI)
    parser.add_argument("--user", default=DEFAULT_USER)
    parser.add_argument("--password", default=DEFAULT_PASS)
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Path to saved joblib model artifact")
    parser.add_argument("--threshold", type=float, default=0.5, help="Probability threshold for suspicious label")
    parser.add_argument("--out-csv", default=None, help="Optional CSV path to save live predictions")
    args = parser.parse_args()

    if not os.path.exists(args.model):
        print(f"[FAIL] Model file not found: {args.model}. Run train_model.py first.")
        sys.exit(1)

    artifact = joblib.load(args.model)
    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    try:
        driver.verify_connectivity()
    except Exception as e:
        print(f"[FAIL] Cannot connect to Neo4j: {e}")
        sys.exit(1)

    score_and_write_back(driver, artifact, args.threshold, args.out_csv)
    driver.close()


if __name__ == "__main__":
    main()
