import pytest
from pathlib import Path
import sys

# Add parent directory to path so we can import modules
sys.path.append(str(Path(__file__).resolve().parent.parent))

from db import init_db, get_db_connection
from engine import execute_scan

@pytest.fixture(autouse=True)
def setup_database():
    """Initialize fresh database for testing."""
    init_db()
    yield

def test_execute_scan_flow():
    """Test that executing a scan updates database statuses and handles execution flow."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Create a test project
    cursor.execute(
        "INSERT INTO projects (name, root_path) VALUES (?, ?)",
        ("Engine Test Project", "C:/Projects/dummy_target")
    )
    project_id = cursor.lastrowid
    
    # Create a queued scan
    cursor.execute(
        "INSERT INTO scans (project_id, status) VALUES (?, ?)",
        (project_id, "queued")
    )
    scan_id = cursor.lastrowid
    conn.commit()
    conn.close()
    
    # Execute scan orchestration
    execute_scan(scan_id, project_id, "C:/Projects/dummy_target")
    
    # Verify results in DB
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT status, files_scanned FROM scans WHERE id = ?", (scan_id,))
    scan = cursor.fetchone()
    
    cursor.execute("SELECT * FROM scan_tool_results WHERE scan_id = ?", (scan_id,))
    tool_results = cursor.fetchall()
    
    conn.close()
    
    assert scan is not None
    # Status should be completed or completed_with_errors depending on tool availability
    assert scan["status"] in ("completed", "completed_with_errors")
    assert len(tool_results) > 0