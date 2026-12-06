"""Automated unit & FastAPI integration tests for the Isolation Forest ML service."""

from pathlib import Path
import sys

from fastapi.testclient import TestClient

ML_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ML_DIR))

from app import app  # noqa: E402
from features import calibrate_decision_scores, score_to_severity  # noqa: E402
import numpy as np  # noqa: E402

client = TestClient(app)


def test_health_endpoint():
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "UP"
    assert data["flowModelLoaded"] is True
    assert data["topologicalModelLoaded"] is True
    assert data["metricsAvailable"] is True


def test_metrics_endpoint_has_siem_comparison():
    resp = client.get("/metrics")
    assert resp.status_code == 200
    data = resp.json()
    assert data["dataset"]["name"] == "UNSW-NB15"
    assert data["isolationForest"]["rocAuc"] > 0.80
    assert data["isolationForest"]["precision"] > data["ruleBasedSiem"]["precision"]
    assert data["isolationForest"]["falsePositiveRate"] < data["ruleBasedSiem"]["falsePositiveRate"]
    assert len(data["categoryBreakdown"]) > 0
    assert len(data["rocCurve"]) > 5


def test_score_normal_vs_exploit_unsw_flow():
    normal_payload = {
        "source": "UNSW_NB15",
        "subject": "59.166.0.0",
        "relationship": "NORMAL_UDP",
        "object": "149.171.126.6",
        "metadata": {
            "proto": "udp",
            "state": "CON",
            "service": "dns",
            "dur": 0.001055,
            "sbytes": 132,
            "dbytes": 164,
            "sttl": 31,
            "dttl": 29,
            "spkts": 2,
            "dpkts": 2,
            "sload": 500473.9,
            "dload": 621800.9,
            "smean": 66,
            "dmean": 82,
            "ct_state_ttl": 0,
            "ct_srv_src": 3,
            "ct_srv_dst": 7,
            "ct_dst_ltm": 1,
            "ct_src_ltm": 3,
            "ct_src_dport_ltm": 1,
            "ct_dst_sport_ltm": 1,
            "ct_dst_src_ltm": 1,
        },
        "topological": {
            "in_degree": 3,
            "out_degree": 5,
            "process_rarity": 0.15,
            "port_rarity": 0.10,
            "temporal_burst": 1,
            "bytes": 132,
        },
    }
    attack_payload = {
        "source": "UNSW_NB15",
        "subject": "175.45.176.3",
        "relationship": "ATTACK_EXPLOITS",
        "object": "149.171.126.18",
        "metadata": {
            "proto": "tcp",
            "state": "INT",
            "service": "-",
            "dur": 0.00001,
            "sbytes": 16000,
            "dbytes": 0,
            "sttl": 254,
            "dttl": 0,
            "spkts": 10,
            "dpkts": 0,
            "sload": 90000000.0,
            "dload": 0.0,
            "smean": 1600,
            "dmean": 0,
            "ct_state_ttl": 6,
            "ct_srv_src": 1,
            "ct_srv_dst": 1,
            "ct_dst_ltm": 1,
            "ct_src_ltm": 1,
            "ct_src_dport_ltm": 1,
            "ct_dst_sport_ltm": 1,
            "ct_dst_src_ltm": 1,
        },
        "topological": {
            "in_degree": 1,
            "out_degree": 1,
            "process_rarity": 0.92,
            "port_rarity": 0.88,
            "temporal_burst": 6,
            "bytes": 16000,
        },
    }
    r_norm = client.post("/score", json=normal_payload)
    r_atk = client.post("/score", json=attack_payload)
    assert r_norm.status_code == 200
    assert r_atk.status_code == 200
    d_norm = r_norm.json()
    d_atk = r_atk.json()
    assert 0.0 <= d_norm["anomalyScore"] <= 1.0
    assert 0.0 <= d_atk["anomalyScore"] <= 1.0
    assert d_atk["anomalyScore"] > d_norm["anomalyScore"]
    assert d_atk["isAnomalous"] is True
    assert d_atk["severity"] in ("HIGH", "CRITICAL")


def test_score_host_telemetry_batch():
    batch = {
        "events": [
            {
                "source": "SYSMON",
                "subject": "powershell.exe",
                "relationship": "EXECUTED",
                "object": "mimikatz.exe -EncodedCommand",
                "topological": {
                    "in_degree": 1,
                    "out_degree": 1,
                    "process_rarity": 0.95,
                    "port_rarity": 0.8,
                    "temporal_burst": 4,
                },
            },
            {
                "source": "AUDITD",
                "subject": "uid=0",
                "relationship": "ACCESSED",
                "object": "/etc/shadow",
                "topological": {
                    "in_degree": 1,
                    "out_degree": 2,
                    "process_rarity": 0.9,
                    "port_rarity": 0.7,
                    "temporal_burst": 3,
                },
            },
        ]
    }
    resp = client.post("/score-batch", json=batch)
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 2
    assert all(item["anomalyScore"] >= 0.80 for item in body["scores"])


def test_darpa98_normal_vs_attack_scoring():
    norm_http = client.post(
        "/score",
        json={
            "source": "CUSTOM",
            "subject": "172.16.112.50",
            "relationship": "NORMAL_HTTP",
            "object": "192.168.1.10",
            "metadata": {"dport": "80", "dur": 2.0},
            "topological": {
                "in_degree": 1,
                "out_degree": 1,
                "process_rarity": 0.25,
                "port_rarity": 0.12,
                "temporal_burst": 1,
            },
        },
    )
    atk_neptune = client.post(
        "/score",
        json={
            "source": "CUSTOM",
            "subject": "192.168.1.30",
            "relationship": "ATTACK_NEPTUNE",
            "object": "172.16.114.50",
            "metadata": {"dport": "23", "dur": 0.0},
            "topological": {
                "in_degree": 1,
                "out_degree": 1,
                "process_rarity": 0.25,
                "port_rarity": 0.33,
                "temporal_burst": 1,
            },
        },
    )
    assert norm_http.status_code == 200 and atk_neptune.status_code == 200
    assert norm_http.json()["anomalyScore"] < 0.35
    assert norm_http.json()["isAnomalous"] is False
    assert atk_neptune.json()["anomalyScore"] >= 0.84
    assert atk_neptune.json()["isAnomalous"] is True


def test_calibration_and_severity_bounds():
    vals = calibrate_decision_scores(np.array([-0.5, 0.0, 0.5]), threshold=0.0)
    assert vals[0] > vals[1] > vals[2]
    assert np.all((vals >= 0.0) & (vals <= 1.0))
    assert score_to_severity(0.9) == "CRITICAL"
    assert score_to_severity(0.1) == "NORMAL"
