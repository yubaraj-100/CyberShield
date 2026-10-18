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
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json()["status"] == "healthy"


def test_project_and_scan_workflow(client, sample_project):
    res = client.post("/api/projects", json={
        "name": "API Test Project",
        "root_path": str(sample_project),
    })
    assert res.status_code == 201
    project_id = res.get_json()["id"]

    scan_res = client.post(f"/api/projects/{project_id}/scans")
    assert scan_res.status_code == 200
    scan_data = scan_res.get_json()
    assert scan_data["status"] == "completed"

    findings_res = client.get(f"/api/scans/{scan_data['scan_id']}/findings")
    assert findings_res.status_code == 200
    assert len(findings_res.get_json()["findings"]) >= 1


def test_scan_of_missing_folder_reports_failed(client, tmp_path):
    res = client.post("/api/projects", json={
        "name": "Missing",
        "root_path": str(tmp_path / "does_not_exist"),
    })
    project_id = res.get_json()["id"]
    scan_res = client.post(f"/api/projects/{project_id}/scans")
    assert scan_res.status_code == 200
    assert scan_res.get_json()["status"] == "failed"


def test_guard_logging_writes_event(client):
    client.get("/api/scans/999/findings")  # 404, but the middleware runs first
    conn = db.get_db_connection()
    try:
        count = conn.execute("SELECT COUNT(*) FROM guard_events").fetchone()[0]
    finally:
        conn.close()
    assert count == 1