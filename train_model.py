"""
train_model.py
==============
Trains unsupervised anomaly detection models on DARPA TC Theia entity
provenance graph features (powerbi_export/ml_entity_features.csv).

Models trained (zero labels required):
    1. Isolation Forest
    2. Local Outlier Factor (LOF, novelty=True)
    3. One-Class SVM
    4. Ensemble Consensus Score (normalized average across all 3 detectors)

If ground-truth labels (is_attack column from starc annotations) are present,
automatically evaluates Precision, Recall, F1, ROC-AUC, and PR-AUC.

Outputs:
    - models/darpa_anomaly_model.joblib
    - powerbi_export/ml_anomaly_scores.csv
    - powerbi_export/ml_model_summary.csv

Usage:
    python train_model.py [--input powerbi_export/ml_entity_features.csv] [--contamination 0.05]
"""

import os
import sys
import argparse
import joblib
import numpy as np
import pandas as pd

from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
)

DEFAULT_INPUT = os.path.join("powerbi_export", "ml_entity_features.csv")
DEFAULT_OUT_DIR = "powerbi_export"
DEFAULT_MODEL_PATH = os.path.join("models", "darpa_anomaly_model.joblib")

RAW_NUMERIC_COLS = [
    "outgoing_events",
    "incoming_events",
    "unique_targets",
    "unique_event_types",
    "write_count",
    "read_count",
    "open_count",
    "exec_count",
    "fork_clone_count",
    "net_connect_count",
    "net_send_count",
    "net_recv_count",
    "mmap_count",
    "total_bytes_written",
    "total_bytes_read",
]


def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    """Create log-scaled counts and behavioral ratios for DARPA CDM entities."""
    raw = df[RAW_NUMERIC_COLS].copy().fillna(0).astype(float)
    feat = pd.DataFrame(index=df.index)

    for col in RAW_NUMERIC_COLS:
        feat[f"log1p_{col}"] = np.log1p(raw[col].clip(lower=0.0))

    total_ev = (raw["outgoing_events"] + raw["incoming_events"]).clip(lower=1.0)
    total_out = raw["outgoing_events"].clip(lower=1.0)
    net_total = raw["net_connect_count"] + raw["net_send_count"] + raw["net_recv_count"]
    file_total = raw["write_count"] + raw["read_count"] + raw["open_count"]

    feat["out_in_ratio"] = np.log1p(raw["outgoing_events"] / (raw["incoming_events"] + 1.0))
    feat["net_ratio"] = net_total / total_ev
    feat["exec_ratio"] = (raw["exec_count"] + raw["fork_clone_count"]) / total_out
    feat["file_ratio"] = file_total / total_ev
    feat["bytes_per_write"] = np.log1p(raw["total_bytes_written"] / raw["write_count"].clip(lower=1.0))
    feat["bytes_per_read"] = np.log1p(raw["total_bytes_read"] / raw["read_count"].clip(lower=1.0))
    feat["target_diversity"] = raw["unique_targets"] / total_out

    return feat


def _minmax(arr: np.ndarray) -> np.ndarray:
    lo, hi = float(np.min(arr)), float(np.max(arr))
    if hi - lo < 1e-12:
        return np.zeros_like(arr, dtype=float)
    return (arr - lo) / (hi - lo)


def score_ensemble(bundle: dict, X: pd.DataFrame):
    """Score entity features using saved scaler + 3 unsupervised detectors."""
    Xs = bundle["scaler"].transform(X.values)
    iso_raw = -bundle["iso"].decision_function(Xs)
    lof_raw = -bundle["lof"].decision_function(Xs)
    svm_raw = -bundle["svm"].decision_function(Xs)

    s_iso = _minmax(iso_raw)
    s_lof = _minmax(lof_raw)
    s_svm = _minmax(svm_raw)
    ensemble_score = (s_iso + s_lof + s_svm) / 3.0

    iso_flag = (bundle["iso"].predict(Xs) == -1).astype(int)
    lof_flag = (bundle["lof"].predict(Xs) == -1).astype(int)
    svm_flag = (bundle["svm"].predict(Xs) == -1).astype(int)
    # Flag entity as anomalous when >= 2 of 3 detectors agree
    consensus_flag = ((iso_flag + lof_flag + svm_flag) >= 2).astype(int)

    return {
        "iso_score": s_iso,
        "lof_score": s_lof,
        "svm_score": s_svm,
        "ensemble_score": ensemble_score,
        "iso_flag": iso_flag,
        "lof_flag": lof_flag,
        "svm_flag": svm_flag,
        "consensus_flag": consensus_flag,
    }


def train_pipeline(df: pd.DataFrame, contamination: float):
    if len(df) < 10:
        raise ValueError(f"Need at least 10 entities to train anomaly detectors, found {len(df)}.")

    X = engineer_features(df)
    scaler = RobustScaler()
    Xs = scaler.fit_transform(X.values)

    n_neighbors = max(2, min(20, len(df) - 1))
    iso = IsolationForest(n_estimators=300, contamination=contamination, random_state=42)
    lof = LocalOutlierFactor(n_neighbors=n_neighbors, contamination=contamination, novelty=True)
    svm = OneClassSVM(nu=min(0.5, max(0.01, contamination)), kernel="rbf", gamma="scale")

    iso.fit(Xs)
    lof.fit(Xs)
    svm.fit(Xs)

    bundle = {
        "model_name": "Unsupervised Ensemble (IF + LOF + OCSVM)",
        "features": list(X.columns),
        "contamination": contamination,
        "scaler": scaler,
        "iso": iso,
        "lof": lof,
        "svm": svm,
    }
    res = score_ensemble(bundle, X)
    return bundle, X, res


def main():
    parser = argparse.ArgumentParser(description="Train unsupervised anomaly detectors on DARPA Theia graph features")
    parser.add_argument("--input", default=DEFAULT_INPUT)
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR)
    parser.add_argument("--model-out", default=DEFAULT_MODEL_PATH)
    parser.add_argument("--contamination", type=float, default=0.05,
                        help="Expected anomaly fraction (default: 0.05)")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        print(f"[FAIL] Feature file not found: {args.input}. Run export_powerbi.py first.")
        sys.exit(1)

    df = pd.read_csv(args.input)
    print("=" * 68)
    print("  DARPA TC Theia — Unsupervised Provenance Anomaly Training")
    print("=" * 68)
    print(f"  Entities      : {len(df):,}")
    print(f"  Contamination : {args.contamination:.2%}\n")

    bundle, X, res = train_pipeline(df, args.contamination)

    os.makedirs(os.path.dirname(args.model_out), exist_ok=True)
    joblib.dump(bundle, args.model_out)
    print(f"[OK] Saved anomaly ensemble: {args.model_out}")

    has_gt = "is_attack" in df.columns and df["is_attack"].notna().any() and (df["is_attack"] != "").any()
    summary_rows = []
    detectors = [
        ("Isolation Forest", res["iso_flag"], res["iso_score"]),
        ("Local Outlier Factor", res["lof_flag"], res["lof_score"]),
        ("One-Class SVM", res["svm_flag"], res["svm_score"]),
        ("Consensus Ensemble (>=2/3)", res["consensus_flag"], res["ensemble_score"]),
    ]

    y_true = None
    if has_gt:
        y_true = pd.to_numeric(df["is_attack"], errors="coerce").fillna(0).astype(int).values

    for name, flags, scores in detectors:
        row = {
            "model_name": name,
            "entities_scored": len(df),
            "flagged_anomalies": int(flags.sum()),
            "flagged_pct": round(float(flags.mean() * 100), 2),
            "mean_score": round(float(scores.mean()), 4),
            "p95_score": round(float(np.percentile(scores, 95)), 4),
        }
        if has_gt and y_true is not None and len(np.unique(y_true)) > 1:
            row.update({
                "precision": round(float(precision_score(y_true, flags, zero_division=0)), 4),
                "recall": round(float(recall_score(y_true, flags, zero_division=0)), 4),
                "f1_score": round(float(f1_score(y_true, flags, zero_division=0)), 4),
                "roc_auc": round(float(roc_auc_score(y_true, scores)), 4),
                "pr_auc": round(float(average_precision_score(y_true, scores)), 4),
            })
        summary_rows.append(row)

    summary_df = pd.DataFrame(summary_rows)
    print("\nDetector Summary:")
    print(summary_df.to_string(index=False))

    out_df = pd.DataFrame({
        "entity_uuid": df["entity_uuid"],
        "primary_label": df["primary_label"].fillna("Entity"),
        "cmd_line": df["cmd_line"].fillna(""),
        "file_path": df["file_path"].fillna(""),
        "remote_address": df["remote_address"].fillna(""),
        "outgoing_events": df["outgoing_events"],
        "incoming_events": df["incoming_events"],
        "iso_score": np.round(res["iso_score"], 4),
        "lof_score": np.round(res["lof_score"], 4),
        "svm_score": np.round(res["svm_score"], 4),
        "anomaly_score": np.round(res["ensemble_score"], 4),
        "is_anomaly": res["consensus_flag"],
        "detector_votes": res["iso_flag"] + res["lof_flag"] + res["svm_flag"],
        "is_attack_gt": df["is_attack"].fillna("") if "is_attack" in df.columns else "",
    }).sort_values(["is_anomaly", "anomaly_score"], ascending=[False, False])

    os.makedirs(args.out_dir, exist_ok=True)
    scores_path = os.path.join(args.out_dir, "ml_anomaly_scores.csv")
    summary_path = os.path.join(args.out_dir, "ml_model_summary.csv")
    out_df.to_csv(scores_path, index=False)
    summary_df.to_csv(summary_path, index=False)

    print(f"\n[OK] Exported ML outputs for Power BI:")
    print(f"     - {scores_path} ({len(out_df):,} rows)")
    print(f"     - {summary_path} ({len(summary_df):,} rows)")


if __name__ == "__main__":
    main()
