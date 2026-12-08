"""Exercise the dashboard and its inventory-analysis routes."""
import sys
from pathlib import Path
from socket import AF_INET, SOCK_DGRAM, SOCK_STREAM, socket

import pytest
from psutil import AccessDenied

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import DEMO_SERVICES, app


@pytest.fixture
def client():
    return app.test_client()


def test_health_route(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_dashboard_has_sample_and_inventory_controls(client):
    page = client.get("/").get_data(as_text=True)
    assert 'id="inventory"' in page
    assert 'id="demo"' in page
    assert "synthetic, rule-labeled data" in page


def test_sample_uses_the_packaged_model_and_ranks_services(client):
    response = client.get("/api/risk/demo")
    assert response.status_code == 200
    services = response.get_json()["services"]
    scores = [service["risk_score"] for service in services]
    assert len(scores) == len(DEMO_SERVICES)
    assert scores == sorted(scores, reverse=True)
    assert services[0]["service"] == "telnet"
    assert services[0]["risk"] == "high"


def test_import_and_demo_use_the_same_ranking(client):
    response = client.post("/api/risk", json=DEMO_SERVICES)
    assert response.status_code == 200
    assert response.get_json() == client.get("/api/risk/demo").get_json()


@pytest.mark.parametrize("records", [[], {}, [None], [{"port": 0}], [DEMO_SERVICES[0]] * 1001])
def test_invalid_inventory_is_rejected(client, records):
    response = client.post("/api/risk", json=records)
    assert response.status_code == 400
    assert response.get_json()["error"]


def test_oversized_inventory_is_rejected(client):
    response = client.post("/api/risk", data=" " * 262145, content_type="application/json")
    assert response.status_code == 413
    assert response.get_json()["error"]


def test_csv_preserves_editable_values_and_accepts_excel_format(client):
    response = client.post("/api/inventory/csv", data=(
        '\ufeffEncrypted,Service,Protocol,Version,Port\r\n'
        ' YES ,SSH,TCP,"OpenSSH, test build",22\r\n'
        'unknown,dns,udp,,bad port\r\n'
        '\r\n'
    ).encode("utf-8"), content_type="text/csv")
    assert response.status_code == 200
    assert response.get_json()["services"] == [
        {"port": "22", "protocol": "tcp", "service": "SSH", "version": "OpenSSH, test build", "encrypted": "yes"},
        {"port": "bad port", "protocol": "udp", "service": "dns", "version": "", "encrypted": "unknown"},
    ]


def test_csv_without_optional_version(client):
    response = client.post("/api/inventory/csv", data="port,protocol,service,encrypted\n22,tcp,ssh,yes\n")
    assert response.get_json()["services"][0]["version"] == ""


@pytest.mark.parametrize("contents", [
    b"service,port\nssh,22\n", b"port,protocol,service,encrypted,PORT\n",
    b"port,protocol,service,encrypted\n", b"port,protocol,service,encrypted\n22,tcp,ssh\n",
    b'port,protocol,service,encrypted\n22,tcp,"ssh,yes\n', b"\xff",
    b"port,protocol,service,encrypted\n" + b"22,tcp,ssh,yes\n" * 1001,
])
def test_invalid_csv_is_rejected(client, contents):
    response = client.post("/api/inventory/csv", data=contents, content_type="text/csv")
    assert response.status_code == 400
    assert response.get_json()["error"]


def test_local_inventory_reports_real_loopback_sockets(client):
    with socket(AF_INET, SOCK_STREAM) as tcp, socket(AF_INET, SOCK_DGRAM) as udp:
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        udp.bind(("127.0.0.1", 0))
        response = client.get("/api/local/endpoints")
        assert response.status_code == 200
        assert response.cache_control.no_store
        endpoints = response.get_json()["endpoints"]
        for sock, protocol in ((tcp, "tcp"), (udp, "udp")):
            assert {
                "address": "127.0.0.1", "port": sock.getsockname()[1],
                "protocol": protocol, "binding": "Loopback",
            } in endpoints


def test_local_inventory_rejects_non_loopback_requests(client):
    response = client.get("/api/local/endpoints", environ_overrides={"REMOTE_ADDR": "192.0.2.1"})
    assert response.status_code == 403


def test_local_inventory_rejects_an_untrusted_host_header(client):
    response = client.get("/api/local/endpoints", headers={"Host": "invalid.example"})
    assert response.status_code == 400


@pytest.mark.parametrize("error_type", [AccessDenied, RuntimeError])
def test_local_inventory_reports_os_permission_errors(client, monkeypatch, error_type):
    def unavailable():
        raise error_type()

    monkeypatch.setattr("app.local_endpoints", unavailable)
    response = client.get("/api/local/endpoints")
    assert response.status_code == 503
    assert response.get_json()["error"]
