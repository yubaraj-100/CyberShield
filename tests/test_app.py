import pytest
from pathlib import Path
import sys

# Add parent directory to path so we can import app.py and db.py
sys.path.append(str(Path(__file__).resolve().parent.parent))

from app import app
from db import init_db

@pytest.fixture(autouse=True)
def setup_database():
    """Initialize fresh database for testing."""
    init_db()
    yield

@pytest.fixture
def client():
    app.config["TESTING"] = True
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
    # 1. Register project
    res = client.post("/api/projects", json={
        "name": "API Test Project",
        "root_path": "C:/Projects/dummy_target"
    })
    
    # Print error details if status code is not 201
    if res.status_code != 201:
        print("\nSERVER ERROR RESPONSE:", res.get_json())
        
    assert res.status_code == 201
    project_data = res.get_json()
    project_id = project_data["id"]
    
    # 2. Trigger scan
    scan_res = client.post(f"/api/projects/{project_id}/scans")
    assert scan_res.status_code == 200
    scan_data = scan_res.get_json()
    scan_id = scan_data["scan_id"]
    assert scan_data["status"] == "completed"
    
    # 3. Retrieve findings
    findings_res = client.get(f"/api/scans/{scan_id}/findings")
    assert findings_res.status_code == 200
    findings_data = findings_res.get_json()
    assert findings_data["scan_id"] == scan_id
    assert "findings" in findings_data