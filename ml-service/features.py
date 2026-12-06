"""Shared feature engineering and score calibration for Isolation Forest models."""

from __future__ import annotations

import math
from typing import Any, Dict, List

import numpy as np
import pandas as pd

# Features shared cleanly across UNSW_NB15_training-set.csv, UNSW_NB15_testing-set.csv,
# and raw 49-column UNSW-NB15_*.csv network telemetry.
FLOW_NUMERIC_FEATURES: List[str] = [
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "sttl",
    "dttl",
    "sloss",
    "dloss",
    "sload",
    "dload",
    "smean",
    "dmean",
    "ct_state_ttl",
    "ct_srv_src",
    "ct_srv_dst",
    "ct_dst_ltm",
    "ct_src_ltm",
    "ct_src_dport_ltm",
    "ct_dst_sport_ltm",
    "ct_dst_src_ltm",
    "is_sm_ips_ports",
]

LOG_TRANSFORM_COLS = {
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "sloss",
    "dloss",
    "sload",
    "dload",
    "smean",
    "dmean",
}

TOPOLOGICAL_FEATURES: List[str] = [
    "in_degree",
    "out_degree",
    "process_rarity",
    "port_rarity",
    "temporal_burst",
    "log_bytes",
]

COMMON_PROTOS = {"tcp": 0.1, "udp": 0.2, "arp": 0.15, "icmp": 0.4}
COMMON_STATES = {"FIN": 0.1, "CON": 0.15, "INT": 0.55, "REQ": 0.6, "RST": 0.7}
COMMON_SERVICES = {
    "-": 0.4,
    "dns": 0.1,
    "http": 0.15,
    "ftp": 0.35,
    "ftp-data": 0.35,
    "smtp": 0.3,
    "ssh": 0.35,
}


def encode_categorical_risk(value: Any, lookup: Dict[str, float], default: float = 0.85) -> float:
    text = str(value or "").strip().lower()
    for k, v in lookup.items():
        if k.lower() == text:
            return v
    return default


def extract_flow_dataframe(df: pd.DataFrame) -> np.ndarray:
    """Convert a UNSW-NB15 DataFrame into a scaled-ready float64 feature matrix."""
    work = pd.DataFrame(index=df.index)
    for col in FLOW_NUMERIC_FEATURES:
        series = pd.to_numeric(df[col], errors="coerce").fillna(0.0) if col in df.columns else pd.Series(0.0, index=df.index)
        series = series.clip(lower=0.0)
        if col in LOG_TRANSFORM_COLS:
            series = np.log1p(series)
        work[col] = series

    # Add derived structural ratio features helpful for unsupervised isolation
    sbytes = pd.to_numeric(df.get("sbytes", 0), errors="coerce").fillna(0.0).clip(lower=0.0)
    dbytes = pd.to_numeric(df.get("dbytes", 0), errors="coerce").fillna(0.0).clip(lower=0.0)
    sttl = pd.to_numeric(df.get("sttl", 0), errors="coerce").fillna(0.0).clip(lower=0.0)
    dttl = pd.to_numeric(df.get("dttl", 0), errors="coerce").fillna(0.0).clip(lower=0.0)

    work["byte_asymmetry"] = np.log1p(sbytes) - np.log1p(dbytes)
    work["ttl_gap"] = np.abs(sttl - dttl)
    work["proto_risk"] = df.get("proto", pd.Series("-", index=df.index)).map(
        lambda v: encode_categorical_risk(v, COMMON_PROTOS, 0.8)
    )
    work["state_risk"] = df.get("state", pd.Series("-", index=df.index)).map(
        lambda v: encode_categorical_risk(v, COMMON_STATES, 0.85)
    )
    work["service_risk"] = df.get("service", pd.Series("-", index=df.index)).map(
        lambda v: encode_categorical_risk(v, COMMON_SERVICES, 0.75)
    )
    return work.to_numpy(dtype=np.float64)


def extract_flow_vector_from_metadata(meta: Dict[str, Any]) -> np.ndarray:
    """Build a single-row flow feature matrix from NormalizedEvent metadata."""
    row: Dict[str, Any] = {}
    for col in FLOW_NUMERIC_FEATURES:
        row[col] = meta.get(col, 0.0)
    for cat in ("proto", "state", "service"):
        if cat in meta:
            row[cat] = meta[cat]
    return extract_flow_dataframe(pd.DataFrame([row]))


def extract_topological_vector(features: Dict[str, Any]) -> np.ndarray:
    """Build topological vector V = [in_degree, out_degree, process_rarity, port_rarity, temporal_burst, log_bytes]."""
    in_deg = float(features.get("in_degree", 1.0) or 1.0)
    out_deg = float(features.get("out_degree", 1.0) or 1.0)
    proc_rarity = float(features.get("process_rarity", 0.5) or 0.5)
    port_rarity = float(features.get("port_rarity", 0.5) or 0.5)
    burst = float(features.get("temporal_burst", 1.0) or 1.0)
    raw_bytes = float(features.get("bytes", features.get("sbytes", 0.0)) or 0.0)

    return np.array(
        [[
            math.log1p(max(0.0, in_deg)),
            math.log1p(max(0.0, out_deg)),
            min(1.0, max(0.0, proc_rarity)),
            min(1.0, max(0.0, port_rarity)),
            math.log1p(max(0.0, burst)),
            math.log1p(max(0.0, raw_bytes)),
        ]],
        dtype=np.float64,
    )


def calibrate_decision_scores(raw_scores: np.ndarray, threshold: float = 0.0, scale: float = 12.0) -> np.ndarray:
    """
    Map IsolationForest decision_function outputs (positive=normal, negative=anomaly)
    into calibrated anomaly weight W in [0.0, 1.0].
    """
    logits = np.clip(-scale * (raw_scores - threshold), -30.0, 30.0)
    weights = 1.0 / (1.0 + np.exp(-logits))
    return np.clip(weights, 0.0, 1.0)


def score_to_severity(weight: float) -> str:
    if weight >= 0.82:
        return "CRITICAL"
    if weight >= 0.65:
        return "HIGH"
    if weight >= 0.45:
        return "MEDIUM"
    if weight >= 0.25:
        return "LOW"
    return "NORMAL"
