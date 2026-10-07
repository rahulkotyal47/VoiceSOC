"""Phase 5 tests: summary text and the /api/command route. Nmap is mocked."""
import json
import sys
from pathlib import Path

import nmap
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app as app_module
import scanner
import summary

REAL_SCAN = scanner.scan  # saved before any test replaces it

FAKE_PORTS = [
    {"port": 22, "protocol": "tcp", "service": "ssh", "version": "OpenSSH 9.9", "encrypted": "yes"},
    {"port": 23, "protocol": "tcp", "service": "telnet", "version": "", "encrypted": "no"},
    {"port": 443, "protocol": "tcp", "service": "https", "version": "nginx 1.27", "encrypted": "yes"},
]


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Test client with fake scan results and a temporary latency file."""
    monkeypatch.setattr(app_module, "LATENCY_PATH", tmp_path / "latency.json")
    monkeypatch.setattr(app_module.scanner, "scan", lambda target: [dict(p) for p in FAKE_PORTS])
    app_module.STATE["last"] = None
    return app_module.app.test_client()


def post(client, text):
    return client.post("/api/command", json={"text": text})


def test_scan_returns_table_summary_and_time(client):
    res = post(client, "scan localhost and tell me the riskiest port")
    data = res.get_json()
    assert res.status_code == 200
    assert data["table"][0]["port"] == 23              # telnet ranked first
    assert data["table"][0]["risk"] == "high"
    assert len(data["summary"]) == 2
    assert "port 23" in data["summary"][0]
    assert data["scan_time_seconds"] >= 0


def test_blocked_target_returns_403(client, monkeypatch):
    monkeypatch.setattr(app_module.scanner, "scan", REAL_SCAN)
    res = post(client, "scan 8.8.8.8")
    assert res.status_code == 403
    assert "not allowed" in res.get_json()["error"]


def test_empty_and_unknown_commands(client):
    assert post(client, "   ").status_code == 400
    res = post(client, "tell me a joke")
    assert res.status_code == 400
    assert "did not understand" in res.get_json()["error"]


def test_missing_nmap_gives_clear_error(client, monkeypatch):
    def boom(target):
        raise nmap.PortScannerError("nmap program was not found")
    monkeypatch.setattr(app_module.scanner, "scan", boom)
    res = post(client, "scan localhost")
    assert res.status_code == 500
    assert "Install Nmap" in res.get_json()["error"]


def test_latency_is_logged(client, tmp_path):
    post(client, "scan localhost")
    post(client, "scan localhost")
    data = json.loads((tmp_path / "latency.json").read_text())
    assert len(data["runs"]) == 2
    assert data["average_seconds"] >= 0
    assert data["runs"][0]["open_ports"] == 3


def test_explain_needs_a_scan_first_then_works(client):
    assert post(client, "explain the riskiest port").status_code == 400
    post(client, "scan localhost")
    res = post(client, "explain the riskiest port")
    data = res.get_json()
    assert res.status_code == 200
    assert "Port 23" in data["summary"][0]
    assert "not encrypted" in data["summary"][1]


def test_history_placeholder_does_not_crash(client):
    assert post(client, "show scan history").status_code == 200


def test_summary_no_ports_and_all_low():
    assert "No open ports" in summary.make_summary([], "localhost")[0]
    low = [{"port": 22, "service": "ssh", "risk": "low", "confidence": 0.9, "encrypted": "yes"}]
    lines = summary.make_summary(low, "localhost")
    assert len(lines) == 2 and "low risk" in lines[1]


def test_summary_counts_other_high_ports():
    ports = [{"port": p, "service": s, "risk": "high"} for p, s in [(23, "telnet"), (21, "ftp"), (445, "microsoft-ds")]]
    assert "2 other ports also rated high" in summary.make_summary(ports, "localhost")[1]
