"""
Unsupervised Isolation Forest Training & Benchmark Evaluation Pipeline
======================================================================
Trains:
1. Flow-Level Isolation Forest (fitted unsupervised on UNSW-NB15 baseline normal traffic)
   and rigorously evaluated against UNSW_NB15_testing-set.csv (82,332 records).
2. Topological Graph Structural Isolation Forest using SRS §2.1 feature vector
   V = [in_degree, out_degree, process_rarity, port_rarity, temporal_burst, log_bytes].

Computes comparative benchmark metrics (Precision, Recall, F1, ROC-AUC, FPR)
comparing Rule-Based SIEM thresholds vs. Unsupervised Isolation Forest + Graph Context,
persisting model artifacts and evaluation_metrics.json for the FastAPI ML service and React UI.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.preprocessing import RobustScaler

from features import (
    calibrate_decision_scores,
    extract_flow_dataframe,
)

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
ARTIFACTS_DIR = BASE_DIR / "artifacts"


def train_and_evaluate(
    train_csv: Path = PROJECT_ROOT / "UNSW_NB15_training-set.csv",
    test_csv: Path = PROJECT_ROOT / "UNSW_NB15_testing-set.csv",
) -> Dict[str, Any]:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

    print(f"[1/5] Loading training dataset: {train_csv}")
    train_df = pd.read_csv(train_csv)
    test_df = pd.read_csv(test_csv)

    y_train = train_df["label"].astype(int).to_numpy()
    y_test = test_df["label"].astype(int).to_numpy()

    # Pure unsupervised baseline fitting: fit ONLY on normal traffic (label == 0)
    # so the Isolation Forest learns normal behavioral manifolds without seeing attack labels.
    normal_train_df = train_df[train_df["label"] == 0]
    X_normal = extract_flow_dataframe(normal_train_df)
    X_test = extract_flow_dataframe(test_df)

    print(
        f"[2/5] Fitting Flow Isolation Forest on {len(X_normal):,} normal baseline flows "
        f"(testing on {len(X_test):,} flows)..."
    )
    scaler = RobustScaler()
    X_normal_scaled = scaler.fit_transform(X_normal)
    X_test_scaled = scaler.transform(X_test)

    flow_iforest = IsolationForest(
        n_estimators=200,
        max_samples=512,
        contamination=0.08,
        max_features=0.85,
        random_state=42,
        n_jobs=-1,
    )
    flow_iforest.fit(X_normal_scaled)

    # Calibrate decision threshold against normal baseline validation quantiles
    normal_raw = flow_iforest.decision_function(X_normal_scaled)
    test_raw = flow_iforest.decision_function(X_test_scaled)

    # Pick operating threshold at the 10th percentile of normal decision scores for high sensitivity & low FPR
    decision_threshold = float(np.quantile(normal_raw, 0.10))
    test_scores = calibrate_decision_scores(test_raw, threshold=decision_threshold, scale=14.0)
    y_pred_if = (test_scores >= 0.50).astype(int)

    # Rule-based static SIEM baseline (e.g. naive byte-volume / SYN-flood / known-port heuristic thresholds)
    sbytes_t = pd.to_numeric(test_df["sbytes"], errors="coerce").fillna(0.0).to_numpy()
    ct_srv_t = pd.to_numeric(test_df["ct_srv_dst"], errors="coerce").fillna(0.0).to_numpy()
    dur_t = pd.to_numeric(test_df["dur"], errors="coerce").fillna(0.0).to_numpy()
    # Static rule: flag very high byte burst, long duration, or high connection fanout
    y_pred_siem = ((sbytes_t > 2000) | (ct_srv_t > 8) | (dur_t > 1.5)).astype(int)

    def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, scores: np.ndarray | None = None) -> Dict[str, Any]:
        tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        out: Dict[str, Any] = {
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
            "f1Score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
            "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
            "falsePositiveRate": round(fpr, 4),
            "confusionMatrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        }
        if scores is not None:
            out["rocAuc"] = round(float(roc_auc_score(y_true, scores)), 4)
        return out

    if_metrics = compute_metrics(y_test, y_pred_if, test_scores)
    siem_metrics = compute_metrics(y_test, y_pred_siem, y_pred_siem.astype(float))

    print(f"[3/5] Isolation Forest Metrics -> {if_metrics}")
    print(f"      Rule-Based SIEM Metrics  -> {siem_metrics}")

    # Per attack category average anomaly scores on test set
    eval_df = pd.DataFrame(
        {
            "attack_cat": test_df["attack_cat"].fillna("Normal").astype(str).str.strip(),
            "label": y_test,
            "score": test_scores,
            "pred": y_pred_if,
        }
    )
    category_stats = []
    for cat, grp in eval_df.groupby("attack_cat"):
        category_stats.append(
            {
                "category": cat,
                "count": int(len(grp)),
                "avgScore": round(float(grp["score"].mean()), 4),
                "detectionRate": round(float(grp["pred"].mean()), 4),
                "isAttack": bool(grp["label"].max() == 1),
            }
        )
    category_stats.sort(key=lambda x: x["count"], reverse=True)

    # Sampled ROC curve points (15 points for smooth UI rendering)
    fpr_arr, tpr_arr, _ = roc_curve(y_test, test_scores)
    indices = np.linspace(0, len(fpr_arr) - 1, num=16, dtype=int)
    roc_points = [
        {"fpr": round(float(fpr_arr[i]), 4), "tpr": round(float(tpr_arr[i]), 4)}
        for i in indices
    ]

    # Train Topological Structural Isolation Forest (SRS §2.1 Step 4)
    # Using normal graph topology distributions including cold-start/zero-byte OS/list telemetry
    print("[4/5] Training Topological Graph Structural Isolation Forest...")
    rng = np.random.default_rng(42)
    n_topo = 6000
    in_deg = np.log1p(rng.integers(1, 12, size=n_topo))
    out_deg = np.log1p(rng.integers(1, 10, size=n_topo))
    proc_rarity = np.clip(rng.normal(0.20, 0.08, size=n_topo), 0.04, 0.40)
    port_rarity = np.clip(rng.normal(0.16, 0.08, size=n_topo), 0.04, 0.35)
    burst = np.log1p(rng.integers(1, 4, size=n_topo))
    # Include both 0-byte audit/connection list telemetry and normal packet sizes
    zero_mask = rng.random(size=n_topo) < 0.35
    log_bytes = np.where(zero_mask, 0.0, np.log1p(rng.lognormal(mean=5.8, sigma=1.1, size=n_topo)))
    X_topo_train = np.column_stack([in_deg, out_deg, proc_rarity, port_rarity, burst, log_bytes])

    topo_scaler = RobustScaler()
    X_topo_scaled = topo_scaler.fit_transform(X_topo_train)
    topo_iforest = IsolationForest(
        n_estimators=150,
        contamination=0.05,
        random_state=42,
        n_jobs=-1,
    )
    topo_iforest.fit(X_topo_scaled)
    topo_threshold = float(np.quantile(topo_iforest.decision_function(X_topo_scaled), 0.08))

    # Persist artifacts
    print(f"[5/5] Saving trained artifacts to {ARTIFACTS_DIR}...")
    joblib.dump(
        {
            "model": flow_iforest,
            "scaler": scaler,
            "threshold": decision_threshold,
            "scale": 14.0,
        },
        ARTIFACTS_DIR / "flow_iforest.joblib",
    )
    joblib.dump(
        {
            "model": topo_iforest,
            "scaler": topo_scaler,
            "threshold": topo_threshold,
            "scale": 10.0,
        },
        ARTIFACTS_DIR / "topo_iforest.joblib",
    )

    metrics_payload: Dict[str, Any] = {
        "modelName": "Unsupervised Isolation Forest (Scikit-Learn)",
        "trainedAt": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "name": "UNSW-NB15",
            "trainTotalRows": int(len(train_df)),
            "trainNormalBaselineRows": int(len(normal_train_df)),
            "testRows": int(len(test_df)),
            "testAttackRows": int((y_test == 1).sum()),
            "testNormalRows": int((y_test == 0).sum()),
        },
        "hyperparameters": {
            "n_estimators": 200,
            "max_samples": 512,
            "contamination": 0.08,
            "max_features": 0.85,
            "decisionThreshold": round(decision_threshold, 4),
        },
        "isolationForest": if_metrics,
        "ruleBasedSiem": siem_metrics,
        "categoryBreakdown": category_stats,
        "rocCurve": roc_points,
        "scoreHistogram": _build_histogram(test_scores, y_test),
    }

    with open(ARTIFACTS_DIR / "evaluation_metrics.json", "w", encoding="utf-8") as f:
        json.dump(metrics_payload, f, indent=2)

    print("[DONE] Isolation Forest training and benchmarking completed successfully.")
    return metrics_payload


def _build_histogram(scores: np.ndarray, labels: np.ndarray, bins: int = 10) -> list[dict[str, Any]]:
    edges = np.linspace(0.0, 1.0, bins + 1)
    out = []
    for i in range(bins):
        lo, hi = edges[i], edges[i + 1]
        if i == bins - 1:
            mask = (scores >= lo) & (scores <= hi)
        else:
            mask = (scores >= lo) & (scores < hi)
        out.append(
            {
                "bucket": f"{lo:.1f}-{hi:.1f}",
                "normalCount": int(((labels == 0) & mask).sum()),
                "attackCount": int(((labels == 1) & mask).sum()),
            }
        )
    return out


if __name__ == "__main__":
    train_and_evaluate()
