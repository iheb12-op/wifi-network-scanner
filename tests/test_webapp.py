"""Integration tests for the Flask web app and REST API."""

import pytest

from webapp.app import create_app


@pytest.fixture
def client(tmp_path, monkeypatch):
    # Redirect the database to a temp file so tests don't pollute reports/
    import webapp.database as database_module
    monkeypatch.setattr(database_module, "DEFAULT_DB_PATH", tmp_path / "test.db")

    app = create_app(demo=True)
    app.config["TESTING"] = True
    return app.test_client()


def test_dashboard_pages_load(client):
    for path in ["/", "/history", "/reports", "/map", "/config"]:
        response = client.get(path)
        assert response.status_code == 200


def test_trigger_scan_returns_analysis(client):
    response = client.post("/api/scan")
    assert response.status_code == 200
    data = response.get_json()
    assert "access_points" in data
    assert "health" in data
    assert len(data["access_points"]) > 0


def test_scan_history_after_scan(client):
    client.post("/api/scan")
    response = client.get("/api/scans")
    assert response.status_code == 200
    assert len(response.get_json()) == 1


def test_config_get_and_update(client):
    response = client.get("/api/config")
    assert response.status_code == 200
    assert "theme" in response.get_json()

    response = client.post("/api/config", json={"scan_interval_minutes": "5"})
    assert response.status_code == 200
    assert response.get_json()["scan_interval_minutes"] == "5"


def test_config_rejects_invalid_interval(client):
    response = client.post("/api/config", json={"scan_interval_minutes": "7"})
    assert response.status_code == 400


def test_map_endpoint_404_without_gps_data(client):
    client.post("/api/scan")
    response = client.get("/api/map")
    assert response.status_code == 404


def test_pdf_report_requires_prior_scan(client):
    response = client.get("/api/reports/pdf")
    assert response.status_code == 404


def test_pdf_report_after_scan(client):
    client.post("/api/scan")
    response = client.get("/api/reports/pdf")
    assert response.status_code == 200
    assert response.content_type == "application/pdf"


def test_scan_detail_not_found(client):
    response = client.get("/api/scans/999")
    assert response.status_code == 404
