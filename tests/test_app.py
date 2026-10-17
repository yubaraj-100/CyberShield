import pytest

import db
from app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True
    app.config["GUARD_LOGGING_ENABLED"] = True
    with app.test_client() as client:
        yield client


def test_health_check(client):
    """Test health check endpoint."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "healthy"


def test_project_and_scan_workflow(client):
    """Test registering a project, triggering a scan, and retrieving findings."""
    res = client.post("/api/projects", json={
        "name": "API Test Project",
        "root_path": "C:/Projects/dummy_target",
    })
    assert res.status_code == 201
    project_id = res.get_json()["id"]

    scan_res = client.post(f"/api/projects/{project_id}/scans")
    assert scan_res.status_code == 200
    scan_data = scan_res.get_json()
    scan_id = scan_data["scan_id"]
    assert scan_data["status"] == "completed"

    findings_res = client.get(f"/api/scans/{scan_id}/findings")
    assert findings_res.status_code == 200
    findings_data = findings_res.get_json()
    assert findings_data["scan_id"] == scan_id
    assert "findings" in findings_data


def test_guard_logging_writes_event(client):
    """The audit log must really write a row (the 404 is expected)."""
    client.get("/api/scans/999/findings")

    conn = db.get_db_connection()
    try:
        count = conn.execute("SELECT COUNT(*) FROM guard_events").fetchone()[0]
    finally:
        conn.close()
    assert count == 1