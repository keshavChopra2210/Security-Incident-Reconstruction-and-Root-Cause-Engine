"""
predict_threats.py
==================
Scores all active :Entity nodes in Neo4j using the trained DARPA unsupervised
anomaly ensemble (models/darpa_anomaly_model.joblib) and writes results back
onto Neo4j nodes:

    n.mlAnomalyScore (float, 0.0 - 1.0)
    n.mlAnomaly      (int, 0 or 1)
    n.mlModel        (str)

Usage:
    python predict_threats.py [--model models/darpa_anomaly_model.joblib]
"""

import os
import sys
import argparse
import joblib
import numpy as np
import pandas as pd
import sklearn.ensemble  # noqa: F401
import sklearn.neighbors  # noqa: F401
import sklearn.svm  # noqa: F401
from neo4j import GraphDatabase

from export_powerbi import ENTITY_FEATURE_QUERY, compute_suspicious_cmd_hits, primary_label
from train_model import engineer_features, score_ensemble

DEFAULT_URI = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
DEFAULT_USER = os.environ.get("NEO4J_USER", "neo4j")
DEFAULT_PASS = os.environ.get("NEO4J_PASS", "neo4j")
DEFAULT_MODEL = os.path.join("models", "darpa_anomaly_model.joblib")


def score_and_write_back(driver, bundle: dict, out_csv: str = None):
    with driver.session() as session:
        records = [dict(r) for r in session.run(ENTITY_FEATURE_QUERY)]

    if not records:
        print("[WARN] No active :Entity nodes found in Neo4j.")
        return

    df = pd.DataFrame(records)
    df["primary_label"] = df["labels"].apply(primary_label)
    df["active_duration_sec"] = pd.to_numeric(df["active_duration_sec"], errors="coerce").fillna(0.0).round(3)
    df["suspicious_cmd_hits"] = [
        compute_suspicious_cmd_hits(r.get("cmd_line", ""), r.get("file_path", ""))
        for _, r in df.iterrows()
    ]
    X = engineer_features(df)[bundle["features"]]
    res = score_ensemble(bundle, X, df)

    updates = [
        {
            "uuid": row["entity_uuid"],
            "score": round(float(threat), 4),
            "ml_score": round(float(ml_sc), 4),
            "risk": round(float(beh_r), 4),
            "flag": int(flag),
            "model": bundle["model_name"],
        }
        for row, threat, ml_sc, beh_r, flag in zip(
            records, res["threat_score"], res["ensemble_score"], res["behavioral_risk"], res["consensus_flag"]
        )
    ]

    with driver.session() as session:
        for i in range(0, len(updates), 5000):
            session.run(
                "UNWIND $rows AS row "
                "MATCH (n:Entity {uuid: row.uuid}) "
                "SET n.mlAnomalyScore = row.score, "
                "    n.mlEnsembleScore = row.ml_score, "
                "    n.mlBehaviorRisk  = row.risk, "
                "    n.mlAnomaly      = row.flag, "
                "    n.mlModel        = row.model",
                rows=updates[i : i + 5000],
            )

    flagged = int(res["consensus_flag"].sum())
    print(f"[OK] Scored {len(updates):,} :Entity nodes in Neo4j using {bundle['model_name']}.")
    print(f"     Consensus anomalies flagged: {flagged} ({flagged * 100 / len(updates):.1f}%)")

    df["anomaly_score"] = np.round(res["threat_score"], 4)
    df["ml_score"] = np.round(res["ensemble_score"], 4)
    df["behavioral_risk"] = np.round(res["behavioral_risk"], 4)
    df["is_anomaly"] = res["consensus_flag"]
    top = df[df["is_anomaly"] == 1].sort_values(["anomaly_score", "behavioral_risk"], ascending=[False, False])
    if not top.empty:
        print("\nTop Anomalous / Threat Entities Written to Neo4j:")
        for _, r in top.head(15).iterrows():
            detail = r["cmd_line"] or r["file_path"] or r["remote_address"] or r["entity_uuid"]
            print(
                f"  threat={r['anomaly_score']:.4f} (ml={r['ml_score']:.3f}, risk={r['behavioral_risk']:.3f}) | "
                f"edges={r['outgoing_edges']:,}/{r['incoming_events']:,} | {str(detail)[:60]}"
            )

    if out_csv:
        os.makedirs(os.path.dirname(out_csv) or ".", exist_ok=True)
        df.sort_values("anomaly_score", ascending=False).to_csv(out_csv, index=False)
        print(f"\n[OK] Saved live scores CSV: {out_csv}")


def main():
    parser = argparse.ArgumentParser(description="Score Neo4j DARPA entities using trained anomaly ensemble")
    parser.add_argument("--uri", default=DEFAULT_URI)
    parser.add_argument("--user", default=DEFAULT_USER)
    parser.add_argument("--password", default=DEFAULT_PASS)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--out-csv", default=None)
    args = parser.parse_args()

    if not os.path.exists(args.model):
        print(f"[FAIL] Model not found: {args.model}. Run train_model.py first.")
        sys.exit(1)

    bundle = joblib.load(args.model)
    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    try:
        driver.verify_connectivity()
    except Exception as e:
        print(f"[FAIL] Cannot connect to Neo4j: {e}")
        sys.exit(1)

    score_and_write_back(driver, bundle, args.out_csv)
    driver.close()


if __name__ == "__main__":
    main()
