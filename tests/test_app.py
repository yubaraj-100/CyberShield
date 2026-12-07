import os

import pytest

import db
from app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True
    app.config["GUARD_LOGGING_ENABLED"] = True
    with app.test_client() as client:
        yield client


def _register(client, name, path):
    return client.post("/api/projects", json={"name": name, "root_path": str(path)})


def test_health_check(client, monkeypatch):
    monkeypatch.setitem(app.config, "AUTH_REQUIRED", True)
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] in {"healthy", "degraded"}
    assert payload["database"]["ok"] is True
    assert payload["checks"]


def test_health_page_and_forced_json(client, monkeypatch):
    monkeypatch.setitem(app.config, "AUTH_REQUIRED", True)
    page = client.get("/health", headers={"Accept": "text/html"})
    assert page.status_code == 200
    assert page.content_type.startswith("text/html")
    assert b"System health" in page.data
    assert b"Database" in page.data
    assert b"Security controls" in page.data

    payload = client.get("/health?format=json")
    assert payload.is_json
    assert payload.get_json()["status"] in {"healthy", "degraded"}
    assert payload.get_json()["database"]["ok"] is True


def test_project_and_scan_workflow(client, sample_project):
    res = _register(client, "API Test Project", sample_project)
    assert res.status_code == 201
    project_id = res.get_json()["id"]

    scan_res = client.post(f"/api/projects/{project_id}/scans")
    assert scan_res.status_code == 200
    scan_data = scan_res.get_json()
    assert scan_data["status"] == "completed"

    findings_res = client.get(f"/api/scans/{scan_data['scan_id']}/findings")
    assert findings_res.status_code == 200
    assert len(findings_res.get_json()["findings"]) >= 1


def test_registering_missing_folder_is_rejected(client, tmp_path):
    res = _register(client, "Missing", tmp_path / "does_not_exist")
    assert res.status_code == 400


def test_registering_system_folder_is_rejected(client):
    system = os.environ.get("SystemRoot") or "/etc"
    res = _register(client, "System", system)
    assert res.status_code == 400


def test_scan_is_refused_if_folder_deleted_after_registration(client, tmp_path):
    folder = tmp_path / "soon_gone"
    folder.mkdir()
    res = _register(client, "Soon gone", folder)
    assert res.status_code == 201
    folder.rmdir()

    scan_res = client.post(f"/api/projects/{res.get_json()['id']}/scans")
    assert scan_res.status_code == 400


def test_guard_logging_writes_event(client):
    client.get("/api/scans/999/findings")  # 404, but the middleware runs first
    conn = db.get_db_connection()
    try:
        count = conn.execute("SELECT COUNT(*) FROM guard_events").fetchone()[0]
    finally:
        conn.close()
    assert count == 1