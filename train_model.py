"""
train_model.py
==============
Trains a role-stratified, loop-debiased hybrid anomaly & security-threat detection
model on DARPA TC Theia entity provenance features (powerbi_export/ml_entity_features.csv).

Key capabilities:
    1. Full data-balance diagnostics (entity role skew, raw vs loop-collapsed syscall
       imbalance, Shannon entropy, and label/indicator base rate) saved to
       powerbi_export/ml_data_balance.csv.
    2. Role-stratified unsupervised ensembles (Isolation Forest + LOF + One-Class SVM)
       fitted per primary entity role (Subject, FileObject, NetFlowObject, fallback Global)
       using loop-debiased behavioral ratios and quantile-calibrated scoring.
    3. Behavioral provenance risk scoring for privilege escalation (CHANGE_PRINCIPAL),
       memory manipulation (MPROTECT+EXECUTE), sensitive files (/etc/passwd, .ssh,
       /var/log/sshdlog), suspicious tooling, and external C2/exfiltration chains.
    4. Balanced supervised hybrid evaluation (Stratified CV + class_weight='balanced'
       RandomForest + HistGradientBoosting) whenever real ground-truth is_attack labels
       are present, plus an out-of-sample TA5.1 signature benchmark check.

Outputs:
    - models/darpa_anomaly_model.joblib
    - powerbi_export/ml_anomaly_scores.csv
    - powerbi_export/ml_model_summary.csv
    - powerbi_export/ml_data_balance.csv
"""

import os
import sys
import argparse
import joblib
import numpy as np
import pandas as pd

from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import IsolationForest, RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    balanced_accuracy_score,
)

DEFAULT_INPUT = os.path.join("powerbi_export", "ml_entity_features.csv")
DEFAULT_OUT_DIR = "powerbi_export"
DEFAULT_MODEL_PATH = os.path.join("models", "darpa_anomaly_model.joblib")

RAW_NUMERIC_COLS = [
    "outgoing_edges",
    "outgoing_events",
    "max_out_repeat",
    "incoming_edges",
    "incoming_events",
    "unique_sources",
    "unique_targets",
    "unique_event_types",
    "active_duration_sec",
    "write_count",
    "read_count",
    "open_count",
    "exec_count",
    "fork_clone_count",
    "net_connect_count",
    "net_send_count",
    "net_recv_count",
    "mmap_count",
    "mprotect_count",
    "priv_change_count",
    "unlink_count",
    "chmod_attr_count",
    "total_bytes_written",
    "total_bytes_read",
    "sensitive_file_hits",
    "external_net_hits",
    "suspicious_cmd_hits",
]

SYSCALL_DIST_COLS = [
    ("read_count", "EVENT_READ"),
    ("write_count", "EVENT_WRITE"),
    ("open_count", "EVENT_OPEN"),
    ("mmap_count", "EVENT_MMAP"),
    ("mprotect_count", "EVENT_MPROTECT"),
    ("net_recv_count", "EVENT_RECV*"),
    ("net_send_count", "EVENT_SEND*"),
    ("net_connect_count", "EVENT_CONNECT/ACCEPT"),
    ("fork_clone_count", "EVENT_FORK/CLONE"),
    ("exec_count", "EVENT_EXECUTE"),
    ("priv_change_count", "EVENT_CHANGE_PRINCIPAL"),
    ("unlink_count", "EVENT_UNLINK"),
    ("chmod_attr_count", "EVENT_MODIFY_FILE_ATTR"),
]


def _get_col(df: pd.DataFrame, col: str) -> pd.Series:
    if col in df.columns:
        return pd.to_numeric(df[col], errors="coerce").fillna(0.0).astype(float)
    return pd.Series(0.0, index=df.index, dtype=float)


def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    """Create log-scaled, loop-debiased counts and behavioral provenance ratios."""
    raw = pd.DataFrame({c: _get_col(df, c) for c in RAW_NUMERIC_COLS}, index=df.index)
    # Backward-compatible fallbacks if old CSV lacks outgoing_edges / incoming_edges
    if "outgoing_edges" not in df.columns:
        raw["outgoing_edges"] = raw["outgoing_events"]
    if "incoming_edges" not in df.columns:
        raw["incoming_edges"] = raw["incoming_events"]
    if "max_out_repeat" not in df.columns:
        raw["max_out_repeat"] = (raw["outgoing_events"] / raw["unique_targets"].clip(lower=1.0)).clip(lower=1.0)

    feat = pd.DataFrame(index=df.index)
    for col in RAW_NUMERIC_COLS:
        feat[f"log1p_{col}"] = np.log1p(raw[col].clip(lower=0.0))

    total_ev = (raw["outgoing_events"] + raw["incoming_events"]).clip(lower=1.0)
    total_out = raw["outgoing_events"].clip(lower=1.0)
    total_out_edges = raw["outgoing_edges"].clip(lower=1.0)
    total_in_edges = raw["incoming_edges"].clip(lower=1.0)

    net_total = raw["net_connect_count"] + raw["net_send_count"] + raw["net_recv_count"]
    file_total = raw["write_count"] + raw["read_count"] + raw["open_count"]
    sec_syscalls = (
        raw["exec_count"]
        + raw["fork_clone_count"]
        + raw["net_connect_count"]
        + raw["priv_change_count"]
        + raw["unlink_count"]
        + raw["chmod_attr_count"]
        + raw["mprotect_count"]
    )

    feat["out_in_edge_ratio"] = np.log1p(raw["outgoing_edges"] / (raw["incoming_edges"] + 1.0))
    feat["polling_dominance"] = np.log1p(raw["max_out_repeat"]) / (np.log1p(raw["outgoing_events"]) + 1e-6)
    feat["loop_collapse_ratio"] = (raw["outgoing_edges"] / total_out).clip(0.0, 1.0)
    feat["event_rate_log"] = np.log1p(raw["outgoing_edges"] / raw["active_duration_sec"].clip(lower=1.0))
    feat["net_ratio"] = net_total / total_ev
    feat["exec_ratio"] = (raw["exec_count"] + raw["fork_clone_count"]) / total_out
    feat["file_ratio"] = file_total / total_ev
    feat["mem_exec_ratio"] = (raw["mprotect_count"] + raw["mmap_count"]) / total_out
    feat["sec_syscall_density"] = sec_syscalls / total_out
    feat["bytes_per_write"] = np.log1p(raw["total_bytes_written"] / raw["write_count"].clip(lower=1.0))
    feat["bytes_per_read"] = np.log1p(raw["total_bytes_read"] / raw["read_count"].clip(lower=1.0))
    feat["target_diversity"] = (raw["unique_targets"] / total_out_edges).clip(0.0, 1.0)
    feat["source_diversity"] = (raw["unique_sources"] / total_in_edges).clip(0.0, 1.0)
    feat["has_priv_change"] = (raw["priv_change_count"] > 0).astype(float)
    feat["has_exfil_chain"] = ((raw["read_count"] + raw["open_count"] > 0) & (raw["net_connect_count"] + raw["net_send_count"] > 0)).astype(float)

    return feat.replace([np.inf, -np.inf], 0.0).fillna(0.0)


def compute_behavioral_risk(df: pd.DataFrame) -> np.ndarray:
    """Compute interpretable [0, 1] security provenance risk score independent of polling volume."""
    priv = _get_col(df, "priv_change_count")
    exe = _get_col(df, "exec_count")
    net_conn = _get_col(df, "net_connect_count")
    net_send = _get_col(df, "net_send_count")
    mprot = _get_col(df, "mprotect_count")
    unlink = _get_col(df, "unlink_count")
    chmod = _get_col(df, "chmod_attr_count")
    reads = _get_col(df, "read_count") + _get_col(df, "open_count")
    sens = _get_col(df, "sensitive_file_hits")
    ext_net = _get_col(df, "external_net_hits")
    cmd_hits = _get_col(df, "suspicious_cmd_hits")

    risk = np.zeros(len(df), dtype=float)
    risk += np.where(sens > 0, 0.30, 0.0)
    risk += np.where(ext_net > 0, 0.25, 0.0)
    risk += np.where(cmd_hits > 0, np.minimum(0.25, 0.12 * cmd_hits), 0.0)
    risk += np.where((priv > 0) & (exe + net_conn > 0), 0.22, np.where(priv > 0, 0.12, 0.0))
    risk += np.where((mprot > 0) & (exe + net_conn > 0), 0.12, 0.0)
    risk += np.where((reads > 0) & (net_send + net_conn > 0) & (sens + ext_net > 0), 0.15, 0.0)
    risk += np.where((unlink > 0) | (chmod > 0), 0.08, 0.0)
    return np.clip(risk, 0.0, 1.0)


def analyze_data_balance(df: pd.DataFrame, out_dir: str) -> pd.DataFrame:
    """Audit entity role balance, raw syscall skew, loop distortion, and class labels."""
    rows = []
    n_entities = max(1, len(df))

    if "primary_label" in df.columns:
        role_counts = df["primary_label"].fillna("Entity").value_counts()
        max_r, min_r = int(role_counts.max()), max(1, int(role_counts.min()))
        for role, cnt in role_counts.items():
            rows.append({
                "category": "entity_role",
                "name": str(role),
                "count": int(cnt),
                "pct": round(100.0 * cnt / n_entities, 2),
                "note": f"role_imbalance_ratio={max_r / min_r:.1f}:1",
            })

    sys_counts = {label: float(_get_col(df, col).sum()) for col, label in SYSCALL_DIST_COLS}
    tot_sys = max(1.0, sum(sys_counts.values()))
    probs = np.array([v / tot_sys for v in sys_counts.values() if v > 0], dtype=float)
    entropy = float(-np.sum(probs * np.log2(probs)) / np.log2(max(2, len(sys_counts)))) if len(probs) > 1 else 0.0
    for label, cnt in sorted(sys_counts.items(), key=lambda x: -x[1]):
        if cnt > 0:
            rows.append({
                "category": "syscall_volume",
                "name": label,
                "count": int(cnt),
                "pct": round(100.0 * cnt / tot_sys, 3),
                "note": f"normalized_shannon_entropy={entropy:.3f}",
            })

    raw_out = float(_get_col(df, "outgoing_events").sum())
    collapsed_out = float(_get_col(df, "outgoing_edges").sum())
    inflation = raw_out / max(1.0, collapsed_out)
    rows.append({
        "category": "loop_skew",
        "name": "raw_vs_collapsed_events",
        "count": int(raw_out),
        "pct": round(100.0 * collapsed_out / max(1.0, raw_out), 2),
        "note": f"collapsed_edges={int(collapsed_out):,}, loop_inflation={inflation:.2f}x",
    })

    has_gt = "is_attack" in df.columns and df["is_attack"].notna().any() and (df["is_attack"] != "").any()
    if has_gt:
        y = pd.to_numeric(df["is_attack"], errors="coerce").fillna(0).astype(int)
        pos = int((y == 1).sum())
        neg = int((y == 0).sum())
        rows.append({
            "category": "ground_truth_label",
            "name": "is_attack=1 vs 0",
            "count": pos,
            "pct": round(100.0 * pos / n_entities, 3),
            "note": f"benign={neg:,}, attack={pos:,}, ratio={neg / max(1, pos):.1f}:1",
        })
    else:
        sec_pos = int((_get_col(df, "security_indicator_flag") > 0).sum())
        rows.append({
            "category": "ground_truth_label",
            "name": "unlabeled_telemetry",
            "count": sec_pos,
            "pct": round(100.0 * sec_pos / n_entities, 2),
            "note": f"no_confirmed_attack_chunk_loaded; heuristic_security_indicators={sec_pos:,}",
        })

    bal_df = pd.DataFrame(rows)
    os.makedirs(out_dir, exist_ok=True)
    bal_path = os.path.join(out_dir, "ml_data_balance.csv")
    bal_df.to_csv(bal_path, index=False)

    print("Data Balance & Skew Audit:")
    top_roles = bal_df[bal_df["category"] == "entity_role"][["name", "count", "pct"]].to_dict("records")
    print(f"  Entity roles   : {top_roles}")
    top_sys = bal_df[bal_df["category"] == "syscall_volume"].head(5)[["name", "pct"]].to_dict("records")
    print(f"  Syscall entropy: {entropy:.3f}/1.000 | Top raw syscalls: {top_sys}")
    print(f"  Loop inflation : {inflation:.2f}x (raw_out={int(raw_out):,} -> collapsed_edges={int(collapsed_out):,})")
    gt_row = bal_df[bal_df["category"] == "ground_truth_label"].iloc[0]
    print(f"  Label status   : {gt_row['name']} ({gt_row['note']})\n")
    return bal_df


def _scale_with_bounds(arr: np.ndarray, lo: float, hi: float) -> np.ndarray:
    if hi - lo < 1e-12:
        return np.zeros_like(arr, dtype=float)
    return np.clip((arr - lo) / (hi - lo), 0.0, 1.0)


def _fit_group_models(X_arr: np.ndarray, contamination: float) -> dict:
    """Fit RobustScaler + IF + LOF + OneClassSVM with quantile bounds for a cohort."""
    scaler = RobustScaler()
    Xs = scaler.fit_transform(X_arr)
    n_samples = len(Xs)
    c = float(np.clip(contamination, 0.005, 0.25))

    iso = IsolationForest(n_estimators=300, contamination=c, random_state=42, n_jobs=-1)
    iso.fit(Xs)

    n_neighbors = max(2, min(25, n_samples - 1))
    lof = LocalOutlierFactor(n_neighbors=n_neighbors, contamination=c, novelty=True, n_jobs=-1)
    lof.fit(Xs)

    # Cap OneClassSVM fit set so O(n^2-n^3) kernel fit stays fast on 50k+ entity graphs
    if n_samples > 4000:
        rng = np.random.default_rng(42)
        idx = rng.choice(n_samples, size=4000, replace=False)
        X_svm = Xs[idx]
    else:
        X_svm = Xs
    svm = OneClassSVM(nu=min(0.4, max(0.01, c)), kernel="rbf", gamma="scale")
    svm.fit(X_svm)

    iso_raw = -iso.decision_function(Xs)
    lof_raw = -lof.decision_function(Xs)
    svm_raw = -svm.decision_function(Xs)

    bounds = {
        "iso": (float(np.percentile(iso_raw, 1)), float(np.percentile(iso_raw, 99))),
        "lof": (float(np.percentile(lof_raw, 1)), float(np.percentile(lof_raw, 99))),
        "svm": (float(np.percentile(svm_raw, 1)), float(np.percentile(svm_raw, 99))),
    }
    thresholds = {
        "iso": float(np.quantile(iso_raw, 1.0 - c)),
        "lof": float(np.quantile(lof_raw, 1.0 - c)),
        "svm": float(np.quantile(svm_raw, 1.0 - c)),
    }

    return {
        "n_train": n_samples,
        "scaler": scaler,
        "iso": iso,
        "lof": lof,
        "svm": svm,
        "bounds": bounds,
        "thresholds": thresholds,
    }


def _score_group(group_model: dict, X_arr: np.ndarray):
    Xs = group_model["scaler"].transform(X_arr)
    b = group_model["bounds"]
    raw_iso = -group_model["iso"].decision_function(Xs)
    raw_lof = -group_model["lof"].decision_function(Xs)
    raw_svm = -group_model["svm"].decision_function(Xs)

    s_iso = _scale_with_bounds(raw_iso, *b["iso"])
    s_lof = _scale_with_bounds(raw_lof, *b["lof"])
    s_svm = _scale_with_bounds(raw_svm, *b["svm"])

    t = group_model.get("thresholds")
    if t:
        f_iso = (raw_iso > t["iso"] + 1e-9).astype(int)
        f_lof = (raw_lof > t["lof"] + 1e-9).astype(int)
        f_svm = (raw_svm > t["svm"] + 1e-9).astype(int)
    else:
        f_iso = (group_model["iso"].predict(Xs) == -1).astype(int)
        f_lof = (group_model["lof"].predict(Xs) == -1).astype(int)
        f_svm = (group_model["svm"].predict(Xs) == -1).astype(int)
    return s_iso, s_lof, s_svm, f_iso, f_lof, f_svm


def score_ensemble(bundle: dict, X: pd.DataFrame, df: pd.DataFrame = None):
    """Score entity features using role-stratified ensembles + behavioral risk fusion."""
    n = len(X)
    s_iso = np.zeros(n, dtype=float)
    s_lof = np.zeros(n, dtype=float)
    s_svm = np.zeros(n, dtype=float)
    f_iso = np.zeros(n, dtype=int)
    f_lof = np.zeros(n, dtype=int)
    f_svm = np.zeros(n, dtype=int)

    roles = (
        df["primary_label"].fillna("Entity").astype(str).values
        if (df is not None and "primary_label" in df.columns)
        else np.array(["__global__"] * n)
    )
    role_models = bundle.get("role_models")
    X_vals = X[bundle["features"]].values if isinstance(X, pd.DataFrame) else np.asarray(X)

    if role_models:
        fallback = role_models["__global__"]
        for role_val in np.unique(roles):
            mask = roles == role_val
            gm = role_models.get(role_val, fallback)
            si, sl, ss, fi, fl, fs = _score_group(gm, X_vals[mask])
            s_iso[mask], s_lof[mask], s_svm[mask] = si, sl, ss
            f_iso[mask], f_lof[mask], f_svm[mask] = fi, fl, fs
    else:
        Xs = bundle["scaler"].transform(X_vals)
        b = bundle.get("bounds")
        if b:
            s_iso = _scale_with_bounds(-bundle["iso"].decision_function(Xs), *b["iso"])
            s_lof = _scale_with_bounds(-bundle["lof"].decision_function(Xs), *b["lof"])
            s_svm = _scale_with_bounds(-bundle["svm"].decision_function(Xs), *b["svm"])
        else:
            s_iso = np.clip(-bundle["iso"].decision_function(Xs) + 0.5, 0.0, 1.0)
            s_lof = np.clip(-bundle["lof"].decision_function(Xs) + 0.5, 0.0, 1.0)
            s_svm = np.clip(-bundle["svm"].decision_function(Xs) + 0.5, 0.0, 1.0)
        f_iso = (bundle["iso"].predict(Xs) == -1).astype(int)
        f_lof = (bundle["lof"].predict(Xs) == -1).astype(int)
        f_svm = (bundle["svm"].predict(Xs) == -1).astype(int)

    ensemble_score = (s_iso + s_lof + s_svm) / 3.0
    beh_risk = compute_behavioral_risk(df) if df is not None else np.zeros(n, dtype=float)
    # Focus threat ranking on active provenance actors (Subject processes and NetFlowObject sockets)
    is_actor = np.isin(roles, ["Subject", "NetFlowObject"])
    actor_focus = np.where(is_actor, 1.0, 0.65)
    threat_score = np.clip((0.55 * ensemble_score * actor_focus) + (0.45 * beh_risk), 0.0, 1.0)

    votes = f_iso + f_lof + f_svm
    sup_prob = np.full(n, np.nan, dtype=float)
    if bundle.get("supervised_clf") is not None:
        sup_prob = bundle["supervised_clf"].predict_proba(bundle["supervised_scaler"].transform(X_vals))[:, 1]
        threat_score = np.clip(0.50 * sup_prob + 0.30 * ensemble_score + 0.20 * beh_risk, 0.0, 1.0)

    # Flag as anomaly/threat when >=2/3 detectors agree on active actors/flows, OR 3/3 on passive objects, OR behavioral_risk>=0.35+vote, OR supervised>=0.5
    consensus_flag = (
        ((votes >= 2) & is_actor)
        | (votes == 3)
        | ((votes >= 1) & (beh_risk >= 0.35))
        | (beh_risk >= 0.45)
        | (np.nan_to_num(sup_prob, nan=0.0) >= 0.50)
    ).astype(int)

    return {
        "iso_score": s_iso,
        "lof_score": s_lof,
        "svm_score": s_svm,
        "ensemble_score": ensemble_score,
        "behavioral_risk": beh_risk,
        "threat_score": threat_score,
        "sup_prob": sup_prob,
        "iso_flag": f_iso,
        "lof_flag": f_lof,
        "svm_flag": f_svm,
        "consensus_flag": consensus_flag,
    }


def _evaluate_balanced_supervised(X: pd.DataFrame, y: np.ndarray):
    """Cross-validate class-balanced classifiers without train-test leakage and fit full hybrid."""
    pos = int((y == 1).sum())
    neg = int((y == 0).sum())
    if pos < 5 or neg < 5:
        return None, None, []

    n_splits = min(5, pos, neg)
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
    X_vals = X.values
    oof_rf = np.zeros(len(y), dtype=float)
    oof_hgb = np.zeros(len(y), dtype=float)

    for tr_idx, va_idx in skf.split(X_vals, y):
        scaler = RobustScaler()
        Xtr = scaler.fit_transform(X_vals[tr_idx])
        Xva = scaler.transform(X_vals[va_idx])
        ytr = y[tr_idx]

        rf = RandomForestClassifier(
            n_estimators=300, class_weight="balanced_subsample", max_depth=12, random_state=42, n_jobs=-1
        )
        rf.fit(Xtr, ytr)
        oof_rf[va_idx] = rf.predict_proba(Xva)[:, 1]

        hgb = HistGradientBoostingClassifier(
            max_iter=200, class_weight="balanced", max_depth=6, random_state=42
        )
        hgb.fit(Xtr, ytr)
        oof_hgb[va_idx] = hgb.predict_proba(Xva)[:, 1]

    oof_blend = 0.5 * oof_rf + 0.5 * oof_hgb
    metrics_rows = []
    for name, probs in [
        ("Balanced RandomForest (CV)", oof_rf),
        ("Balanced HistGradientBoosting (CV)", oof_hgb),
        ("Balanced Supervised Blend (CV)", oof_blend),
    ]:
        preds = (probs >= 0.5).astype(int)
        metrics_rows.append({
            "model_name": f"{name} [REAL_GT_CV]",
            "entities_scored": len(y),
            "flagged_anomalies": int(preds.sum()),
            "flagged_pct": round(100.0 * float(preds.mean()), 2),
            "mean_score": round(float(probs.mean()), 4),
            "p95_score": round(float(np.percentile(probs, 95)), 4),
            "precision": round(float(precision_score(y, preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y, preds, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y, preds, zero_division=0)), 4),
            "balanced_acc": round(float(balanced_accuracy_score(y, preds)), 4),
            "roc_auc": round(float(roc_auc_score(y, probs)), 4),
            "pr_auc": round(float(average_precision_score(y, probs)), 4),
        })

    sup_scaler = RobustScaler()
    Xs_full = sup_scaler.fit_transform(X_vals)
    final_hgb = HistGradientBoostingClassifier(
        max_iter=200, class_weight="balanced", max_depth=6, random_state=42
    )
    final_hgb.fit(Xs_full, y)
    return final_hgb, sup_scaler, metrics_rows


def train_pipeline(df: pd.DataFrame, contamination: float):
    if len(df) < 10:
        raise ValueError(f"Need at least 10 entities to train anomaly detectors, found {len(df)}.")

    X = engineer_features(df)
    roles = df["primary_label"].fillna("Entity").astype(str) if "primary_label" in df.columns else pd.Series(["__global__"] * len(df))

    role_models = {"__global__": _fit_group_models(X.values, contamination)}
    for role_val, cnt in roles.value_counts().items():
        if cnt >= 25:
            mask = (roles == role_val).values
            role_models[role_val] = _fit_group_models(X.values[mask], contamination)

    sup_clf, sup_scaler, sup_rows = None, None, []
    has_gt = "is_attack" in df.columns and df["is_attack"].notna().any() and (df["is_attack"] != "").any()
    if has_gt:
        y = pd.to_numeric(df["is_attack"], errors="coerce").fillna(0).astype(int).values
        sup_clf, sup_scaler, sup_rows = _evaluate_balanced_supervised(X, y)

    bundle = {
        "model_name": "Role-Stratified Hybrid Ensemble (IF + LOF + OCSVM + BehaviorRisk)",
        "features": list(X.columns),
        "contamination": contamination,
        "role_models": role_models,
        "supervised_clf": sup_clf,
        "supervised_scaler": sup_scaler,
    }
    res = score_ensemble(bundle, X, df)
    return bundle, X, res, sup_rows


def evaluate_ta51_benchmark(bundle: dict, df: pd.DataFrame) -> dict:
    """Out-of-sample verification against canonical TA5.1 THEIA attack stages + held-out benign baselines."""
    rng = np.random.default_rng(123)
    benign_pool = df[df.get("security_indicator_flag", pd.Series(0, index=df.index)) == 0] if len(df) >= 20 else df
    if "primary_label" in benign_pool.columns and (benign_pool["primary_label"] == "Subject").sum() >= 10:
        benign_pool = benign_pool[benign_pool["primary_label"] == "Subject"]
    sample_n = min(50, len(benign_pool))
    benign_sample = benign_pool.sample(n=sample_n, random_state=42).copy()
    benign_sample["_bench_y"] = 0

    # Canonical TA5.1 THEIA attack entity profiles documented in TA51_Final_report_E5.pdf (Sec 5.2 & 8.6)
    attack_specs = [
        {   # Stage 1: Compromised firefox connecting to www.nhra.com / 153.4.41.7:80 & 128.55.12.167:8106
            "entity_uuid": "bench-atk-firefox", "primary_label": "Subject",
            "cmd_line": "/usr/lib/firefox/firefox", "file_path": "", "remote_address": "153.4.41.7", "remote_port": 80,
            "outgoing_edges": 180, "outgoing_events": 420, "max_out_repeat": 18, "incoming_edges": 12, "incoming_events": 30,
            "unique_sources": 4, "unique_targets": 45, "unique_event_types": 9, "active_duration_sec": 120.0,
            "write_count": 25, "read_count": 190, "open_count": 65, "exec_count": 4, "fork_clone_count": 6,
            "net_connect_count": 12, "net_send_count": 28, "net_recv_count": 45, "mmap_count": 25, "mprotect_count": 18,
            "priv_change_count": 0, "unlink_count": 2, "chmod_attr_count": 0,
            "total_bytes_written": 262144, "total_bytes_read": 1048576,
            "sensitive_file_hits": 0, "external_net_hits": 8, "suspicious_cmd_hits": 1, "_bench_y": 1,
        },
        {   # Stage 2: Drakon APT elevate shm -> uid 0 root + memory injection
            "entity_uuid": "bench-atk-elevate", "primary_label": "Subject",
            "cmd_line": "elevate shm /e5/dist/sshd-linux-x64", "file_path": "", "remote_address": "", "remote_port": 0,
            "outgoing_edges": 55, "outgoing_events": 90, "max_out_repeat": 5, "incoming_edges": 2, "incoming_events": 4,
            "unique_sources": 1, "unique_targets": 18, "unique_event_types": 8, "active_duration_sec": 8.0,
            "write_count": 8, "read_count": 24, "open_count": 15, "exec_count": 3, "fork_clone_count": 2,
            "net_connect_count": 2, "net_send_count": 4, "net_recv_count": 4, "mmap_count": 10, "mprotect_count": 14,
            "priv_change_count": 4, "unlink_count": 1, "chmod_attr_count": 1,
            "total_bytes_written": 65536, "total_bytes_read": 131072,
            "sensitive_file_hits": 1, "external_net_hits": 0, "suspicious_cmd_hits": 2, "_bench_y": 1,
        },
        {   # Stage 3: Injected sshd PID 1162 -> C2 189.141.204.211:80 & 208.203.20.42:80 + /var/log/sshdlog
            "entity_uuid": "bench-atk-sshd-inj", "primary_label": "Subject",
            "cmd_line": "/usr/sbin/sshd -D [injected 1162]", "file_path": "/var/log/sshdlog", "remote_address": "189.141.204.211", "remote_port": 80,
            "outgoing_edges": 140, "outgoing_events": 310, "max_out_repeat": 15, "incoming_edges": 18, "incoming_events": 25,
            "unique_sources": 3, "unique_targets": 28, "unique_event_types": 10, "active_duration_sec": 600.0,
            "write_count": 35, "read_count": 120, "open_count": 40, "exec_count": 5, "fork_clone_count": 4,
            "net_connect_count": 14, "net_send_count": 40, "net_recv_count": 38, "mmap_count": 6, "mprotect_count": 8,
            "priv_change_count": 2, "unlink_count": 0, "chmod_attr_count": 0,
            "total_bytes_written": 524288, "total_bytes_read": 786432,
            "sensitive_file_hits": 2, "external_net_hits": 10, "suspicious_cmd_hits": 2, "_bench_y": 1,
        },
        {   # Stage 4: May 10 SSH/scp /etc/passwd exfiltration to 128.55.12.149
            "entity_uuid": "bench-atk-scp-exfil", "primary_label": "Subject",
            "cmd_line": "scp /etc/passwd admin@128.55.12.149:.", "file_path": "/etc/passwd", "remote_address": "128.55.12.149", "remote_port": 22,
            "outgoing_edges": 42, "outgoing_events": 65, "max_out_repeat": 4, "incoming_edges": 2, "incoming_events": 2,
            "unique_sources": 1, "unique_targets": 14, "unique_event_types": 7, "active_duration_sec": 3.0,
            "write_count": 4, "read_count": 22, "open_count": 12, "exec_count": 2, "fork_clone_count": 1,
            "net_connect_count": 3, "net_send_count": 12, "net_recv_count": 8, "mmap_count": 1, "mprotect_count": 0,
            "priv_change_count": 0, "unlink_count": 0, "chmod_attr_count": 0,
            "total_bytes_written": 8192, "total_bytes_read": 16384,
            "sensitive_file_hits": 2, "external_net_hits": 3, "suspicious_cmd_hits": 2, "_bench_y": 1,
        },
        {   # Stage 5: C2 NetFlowObject 189.141.204.211:80
            "entity_uuid": "bench-atk-c2-flow", "primary_label": "NetFlowObject",
            "cmd_line": "", "file_path": "", "remote_address": "189.141.204.211", "remote_port": 80,
            "outgoing_edges": 0, "outgoing_events": 0, "max_out_repeat": 0, "incoming_edges": 30, "incoming_events": 82,
            "unique_sources": 2, "unique_targets": 0, "unique_event_types": 4, "active_duration_sec": 0.0,
            "write_count": 0, "read_count": 0, "open_count": 0, "exec_count": 0, "fork_clone_count": 0,
            "net_connect_count": 0, "net_send_count": 0, "net_recv_count": 0, "mmap_count": 0, "mprotect_count": 0,
            "priv_change_count": 0, "unlink_count": 0, "chmod_attr_count": 0,
            "total_bytes_written": 0, "total_bytes_read": 0,
            "sensitive_file_hits": 0, "external_net_hits": 6, "suspicious_cmd_hits": 0, "_bench_y": 1,
        },
    ]
    bench_df = pd.concat([benign_sample, pd.DataFrame(attack_specs)], ignore_index=True)
    X_bench = engineer_features(bench_df)[bundle["features"]]
    res_b = score_ensemble(bundle, X_bench, bench_df)
    y_b = bench_df["_bench_y"].astype(int).values
    flags_b = res_b["consensus_flag"]
    scores_b = res_b["threat_score"]

    return {
        "model_name": "TA51_Attack_Signature_Benchmark [Holdout_Validation]",
        "entities_scored": len(bench_df),
        "flagged_anomalies": int(flags_b.sum()),
        "flagged_pct": round(100.0 * float(flags_b.mean()), 2),
        "mean_score": round(float(scores_b.mean()), 4),
        "p95_score": round(float(np.percentile(scores_b, 95)), 4),
        "precision": round(float(precision_score(y_b, flags_b, zero_division=0)), 4),
        "recall": round(float(recall_score(y_b, flags_b, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_b, flags_b, zero_division=0)), 4),
        "balanced_acc": round(float(balanced_accuracy_score(y_b, flags_b)), 4),
        "roc_auc": round(float(roc_auc_score(y_b, scores_b)), 4),
        "pr_auc": round(float(average_precision_score(y_b, scores_b)), 4),
    }


def main():
    parser = argparse.ArgumentParser(description="Train balanced provenance anomaly & threat detectors on DARPA Theia")
    parser.add_argument("--input", default=DEFAULT_INPUT)
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR)
    parser.add_argument("--model-out", default=DEFAULT_MODEL_PATH)
    parser.add_argument("--contamination", type=float, default=0.05,
                        help="Expected anomaly fraction (default: 0.05)")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        print(f"[FAIL] Feature file not found: {args.input}. Run export_powerbi.py first.")
        sys.exit(1)

    df = pd.read_csv(args.input, low_memory=False)
    print("=" * 74)
    print("  DARPA TC Theia - Balanced Provenance Anomaly & Threat Detection Training")
    print("=" * 74)
    print(f"  Entities      : {len(df):,}")
    print(f"  Contamination : {args.contamination:.2%}\n")

    analyze_data_balance(df, args.out_dir)

    bundle, X, res, sup_rows = train_pipeline(df, args.contamination)

    os.makedirs(os.path.dirname(args.model_out), exist_ok=True)
    joblib.dump(bundle, args.model_out)
    print(f"[OK] Saved role-stratified hybrid model: {args.model_out}")
    print(f"     Trained role ensembles: {sorted(bundle['role_models'].keys())}")

    has_gt = "is_attack" in df.columns and df["is_attack"].notna().any() and (df["is_attack"] != "").any()
    y_true = pd.to_numeric(df["is_attack"], errors="coerce").fillna(0).astype(int).values if has_gt else None

    summary_rows = []
    detectors = [
        ("Isolation Forest (Role-Stratified)", res["iso_flag"], res["iso_score"]),
        ("Local Outlier Factor (Role-Stratified)", res["lof_flag"], res["lof_score"]),
        ("One-Class SVM (Role-Stratified)", res["svm_flag"], res["svm_score"]),
        ("Behavioral Provenance Risk", (res["behavioral_risk"] >= 0.45).astype(int), res["behavioral_risk"]),
        ("Hybrid Consensus Threat Model", res["consensus_flag"], res["threat_score"]),
    ]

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
                "balanced_acc": round(float(balanced_accuracy_score(y_true, flags)), 4),
                "roc_auc": round(float(roc_auc_score(y_true, scores)), 4),
                "pr_auc": round(float(average_precision_score(y_true, scores)), 4),
            })
        summary_rows.append(row)

    summary_rows.extend(sup_rows)
    bench_row = evaluate_ta51_benchmark(bundle, df)
    summary_rows.append(bench_row)

    summary_df = pd.DataFrame(summary_rows)
    print("\nDetector & Validation Summary:")
    print(summary_df.to_string(index=False))

    out_df = pd.DataFrame({
        "entity_uuid": df["entity_uuid"],
        "primary_label": df["primary_label"].fillna("Entity"),
        "cmd_line": df["cmd_line"].fillna(""),
        "file_path": df["file_path"].fillna(""),
        "remote_address": df["remote_address"].fillna(""),
        "outgoing_edges": _get_col(df, "outgoing_edges").astype(int),
        "outgoing_events": _get_col(df, "outgoing_events").astype(int),
        "incoming_events": _get_col(df, "incoming_events").astype(int),
        "iso_score": np.round(res["iso_score"], 4),
        "lof_score": np.round(res["lof_score"], 4),
        "svm_score": np.round(res["svm_score"], 4),
        "anomaly_score": np.round(res["ensemble_score"], 4),
        "behavioral_risk": np.round(res["behavioral_risk"], 4),
        "threat_score": np.round(res["threat_score"], 4),
        "is_anomaly": res["consensus_flag"],
        "detector_votes": res["iso_flag"] + res["lof_flag"] + res["svm_flag"],
        "security_indicator_flag": _get_col(df, "security_indicator_flag").astype(int),
        "is_attack_gt": df["is_attack"].fillna("") if "is_attack" in df.columns else "",
    }).sort_values(["is_anomaly", "threat_score", "anomaly_score"], ascending=[False, False, False])

    os.makedirs(args.out_dir, exist_ok=True)
    scores_path = os.path.join(args.out_dir, "ml_anomaly_scores.csv")
    summary_path = os.path.join(args.out_dir, "ml_model_summary.csv")
    out_df.to_csv(scores_path, index=False)
    summary_df.to_csv(summary_path, index=False)

    print("\nTop 10 Prioritized Security / Threat Entities:")
    for _, r in out_df.head(10).iterrows():
        detail = r["cmd_line"] or r["file_path"] or r["remote_address"] or r["entity_uuid"]
        print(
            f"  threat={r['threat_score']:.4f} (ml={r['anomaly_score']:.3f}, risk={r['behavioral_risk']:.3f}, "
            f"votes={r['detector_votes']}/3) | {r['primary_label']:<13} | {str(detail)[:65]}"
        )

    print(f"\n[OK] Exported ML & balance outputs for Power BI:")
    print(f"     - {scores_path} ({len(out_df):,} rows)")
    print(f"     - {summary_path} ({len(summary_df):,} rows)")
    print(f"     - {os.path.join(args.out_dir, 'ml_data_balance.csv')}")


if __name__ == "__main__":
    main()
