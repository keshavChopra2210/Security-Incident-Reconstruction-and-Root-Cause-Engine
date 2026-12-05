"""
train_model.py
==============
Trains and evaluates supervised & unsupervised ML models on the APT29
graph/behavioral process features exported by export_powerbi.py.

Models evaluated (5-fold Stratified Cross-Validation + out-of-fold scoring):
    1. Random Forest (balanced class weights)
    2. Gradient Boosting Classifier (balanced sample weights)
    3. Logistic Regression (StandardScaler + balanced class weights)
    4. Isolation Forest (unsupervised anomaly detector)

Outputs:
    - models/apt29_best_model.joblib
    - powerbi_export/ml_metrics.csv
    - powerbi_export/ml_predictions.csv
    - powerbi_export/ml_feature_importance.csv

Usage:
    python train_model.py [--input powerbi_export/ml_process_features.csv]
"""

import os
import sys
import argparse
import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import StratifiedKFold
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, IsolationForest
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
)

DEFAULT_INPUT = os.path.join("powerbi_export", "ml_process_features.csv")
DEFAULT_OUT_DIR = "powerbi_export"
DEFAULT_MODEL_PATH = os.path.join("models", "apt29_best_model.joblib")

BASE_FEATURES = [
    "outgoing_events",
    "incoming_events",
    "exec_child_count",
    "file_create_count",
    "file_delete_count",
    "image_load_count",
    "registry_count",
    "net_connect_count",
    "dns_query_count",
    "remote_thread_count",
    "process_access_count",
    "lsass_access_count",
    "powershell_count",
]


def engineer_features(df: pd.DataFrame):
    """Build numeric graph + behavioral ratio features from raw process counts."""
    feat = df[BASE_FEATURES].copy().fillna(0).astype(float)

    # Derived behavioral ratios & structural graph signals
    total_out = feat["outgoing_events"].clip(lower=1.0)
    feat["out_in_ratio"] = feat["outgoing_events"] / (feat["incoming_events"] + 1.0)
    feat["net_event_ratio"] = (feat["net_connect_count"] + feat["dns_query_count"]) / total_out
    feat["file_churn_ratio"] = (feat["file_create_count"] + feat["file_delete_count"]) / total_out
    feat["injection_access_ratio"] = (feat["remote_thread_count"] + feat["lsass_access_count"]) / total_out
    feat["is_system_user"] = (
        df["user"].fillna("").str.upper().str.contains("SYSTEM|LOCAL SERVICE|NETWORK SERVICE")
    ).astype(float)
    feat["is_lolbin_image"] = (
        df["image"].fillna("").str.lower().str.contains(
            r"powershell|cmd\.exe|rundll32|psexec|python|wmic|bitsadmin|csc\.exe|\.scr"
        )
    ).astype(float)

    return feat


def compute_metrics(name: str, model_type: str, y_true: np.ndarray, y_pred: np.ndarray, y_score: np.ndarray) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "model_name": name,
        "model_type": model_type,
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_score)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_score)), 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }


def evaluate_models(X: pd.DataFrame, y: np.ndarray):
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    X_vals = X.values

    models = {
        "Random Forest": (
            "Supervised",
            lambda: RandomForestClassifier(
                n_estimators=300,
                max_depth=8,
                min_samples_leaf=2,
                class_weight="balanced",
                random_state=42,
                n_jobs=-1,
            ),
        ),
        "Gradient Boosting": (
            "Supervised",
            lambda: GradientBoostingClassifier(
                n_estimators=200,
                learning_rate=0.05,
                max_depth=3,
                random_state=42,
            ),
        ),
        "Logistic Regression": (
            "Supervised",
            lambda: Pipeline([
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(class_weight="balanced", max_iter=1000, random_state=42)),
            ]),
        ),
    }

    oof_preds = {}
    oof_scores = {}
    metrics_rows = []

    for name, (mtype, builder) in models.items():
        preds = np.zeros(len(y), dtype=int)
        scores = np.zeros(len(y), dtype=float)

        for train_idx, val_idx in skf.split(X_vals, y):
            clf = builder()
            if name == "Gradient Boosting":
                sw = compute_sample_weight("balanced", y[train_idx])
                clf.fit(X_vals[train_idx], y[train_idx], sample_weight=sw)
            else:
                clf.fit(X_vals[train_idx], y[train_idx])

            probs = clf.predict_proba(X_vals[val_idx])[:, 1]
            scores[val_idx] = probs
            preds[val_idx] = (probs >= 0.5).astype(int)

        oof_preds[name] = preds
        oof_scores[name] = scores
        metrics_rows.append(compute_metrics(name, mtype, y, preds, scores))

    # Unsupervised baseline: Isolation Forest (trained without labels)
    contamination = max(0.01, float(y.mean()))
    iso = Pipeline([
        ("scaler", StandardScaler()),
        ("iso", IsolationForest(n_estimators=300, contamination=contamination, random_state=42)),
    ])
    iso.fit(X_vals)
    raw_iso_pred = iso.predict(X_vals)  # -1 = anomaly, 1 = normal
    iso_preds = (raw_iso_pred == -1).astype(int)
    # Higher score = more anomalous
    iso_scores = -iso.named_steps["iso"].decision_function(
        iso.named_steps["scaler"].transform(X_vals)
    )
    oof_preds["Isolation Forest"] = iso_preds
    oof_scores["Isolation Forest"] = iso_scores
    metrics_rows.append(compute_metrics("Isolation Forest", "Unsupervised", y, iso_preds, iso_scores))

    metrics_df = pd.DataFrame(metrics_rows).sort_values(
        by=["f1_score", "pr_auc", "roc_auc"], ascending=False
    )
    return metrics_df, oof_preds, oof_scores, models


def main():
    parser = argparse.ArgumentParser(description="Train ML models on APT29 Neo4j process features")
    parser.add_argument("--input", default=DEFAULT_INPUT, help="Path to ml_process_features.csv")
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR, help="Folder for Power BI ML CSV outputs")
    parser.add_argument("--model-out", default=DEFAULT_MODEL_PATH, help="Path to save best joblib model")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        print(f"[FAIL] Input file not found: {args.input}")
        sys.exit(1)

    df = pd.read_csv(args.input)
    y = df["is_suspicious"].astype(int).values
    X = engineer_features(df)

    print("=" * 68)
    print("  APT29 Provenance ML Training (5-Fold Stratified Cross-Validation)")
    print("=" * 68)
    print(f"  Samples  : {len(df):,} processes ({int(y.sum())} suspicious, {int((y == 0).sum())} benign)")
    print(f"  Features : {X.shape[1]} graph + behavioral features\n")

    metrics_df, oof_preds, oof_scores, model_builders = evaluate_models(X, y)

    print("Model Comparison (Out-of-Fold 5-Fold CV):")
    print(metrics_df.to_string(index=False))
    print()

    # Select best supervised model by F1 then PR-AUC
    sup_df = metrics_df[metrics_df["model_type"] == "Supervised"]
    best_name = sup_df.iloc[0]["model_name"]
    print(f"[OK] Best supervised model: {best_name}")

    # Refit best model on full dataset for deployment & feature importance
    _, builder = model_builders[best_name]
    best_model = builder()
    if best_name == "Gradient Boosting":
        sw = compute_sample_weight("balanced", y)
        best_model.fit(X.values, y, sample_weight=sw)
    else:
        best_model.fit(X.values, y)

    os.makedirs(os.path.dirname(args.model_out), exist_ok=True)
    joblib.dump({"model_name": best_name, "features": list(X.columns), "model": best_model}, args.model_out)
    print(f"[OK] Saved model artifact: {args.model_out}")

    # Export feature importances
    if hasattr(best_model, "feature_importances_"):
        importances = best_model.feature_importances_
    elif isinstance(best_model, Pipeline) and hasattr(best_model.named_steps.get("clf"), "coef_"):
        importances = np.abs(best_model.named_steps["clf"].coef_[0])
    else:
        importances = np.zeros(X.shape[1])

    fi_df = pd.DataFrame({
        "feature_name": list(X.columns),
        "importance": np.round(importances, 6),
    }).sort_values("importance", ascending=False)

    print("\nTop 10 Most Important Features:")
    print(fi_df.head(10).to_string(index=False))

    # Export predictions table for Power BI
    best_oof_pred = oof_preds[best_name]
    best_oof_prob = oof_scores[best_name]
    iso_scores = oof_scores["Isolation Forest"]

    pred_df = pd.DataFrame({
        "process_uuid": df["process_uuid"],
        "host_name": df["host_name"],
        "image": df["image"].fillna(""),
        "cmd_line": df["cmd_line"].fillna(""),
        "user": df["user"].fillna(""),
        "outgoing_events": df["outgoing_events"],
        "true_label": y,
        "predicted_label": best_oof_pred,
        "threat_probability": np.round(best_oof_prob, 4),
        "iso_anomaly_score": np.round(iso_scores, 4),
        "prediction_outcome": np.where(
            (y == 1) & (best_oof_pred == 1), "True Positive",
            np.where(
                (y == 0) & (best_oof_pred == 0), "True Negative",
                np.where((y == 0) & (best_oof_pred == 1), "False Positive", "False Negative")
            ),
        ),
        "attack_reason": df["attack_reason"].fillna(""),
    }).sort_values("threat_probability", ascending=False)

    os.makedirs(args.out_dir, exist_ok=True)
    metrics_path = os.path.join(args.out_dir, "ml_metrics.csv")
    preds_path = os.path.join(args.out_dir, "ml_predictions.csv")
    fi_path = os.path.join(args.out_dir, "ml_feature_importance.csv")

    metrics_df.to_csv(metrics_path, index=False)
    pred_df.to_csv(preds_path, index=False)
    fi_df.to_csv(fi_path, index=False)

    print(f"\n[OK] Exported ML results for Power BI:")
    print(f"     - {metrics_path} ({len(metrics_df)} rows)")
    print(f"     - {preds_path} ({len(pred_df)} rows)")
    print(f"     - {fi_path} ({len(fi_df)} rows)")


if __name__ == "__main__":
    main()
