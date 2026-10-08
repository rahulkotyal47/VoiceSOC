"""Phase 1 and 6 tests: health route and dashboard page."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import app


def test_health_route():
    client = app.test_client()
    res = client.get("/health")
    assert res.status_code == 200
    assert res.get_json() == {"status": "ok"}


def test_dashboard_has_command_box_and_banner():
    client = app.test_client()
    html = client.get("/").get_data(as_text=True)
    assert 'id="command"' in html
    assert 'id="run"' in html
    assert "Scan only machines you own." in html


def test_dashboard_has_summary_table_and_history():
    html = app.test_client().get("/").get_data(as_text=True)
    for element_id in ("summary-card", "results-table", "results-body", "history-list", "scan-time"):
        assert f'id="{element_id}"' in html


def test_static_files_are_served():
    client = app.test_client()
    assert client.get("/static/app.js").status_code == 200
    css = client.get("/static/style.css")
    assert css.status_code == 200
    # Each risk level has its own color style.
    for level in ("high", "medium", "low"):
        assert f".badge.{level}" in css.get_data(as_text=True)
