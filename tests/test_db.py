import sqlite3
import pytest
from pathlib import Path

# Add parent directory to path so we can import db.py
import sys
sys.path.append(str(Path(__file__).resolve().parent.parent))

from db import get_db_connection, init_db

@pytest.fixture(autouse=True)
def setup_database():
    """Initialize a fresh database for testing."""
    init_db()
    yield

def test_project_insertion():
    """Test inserting a valid project and retrieving it."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute(
        "INSERT INTO projects (name, root_path) VALUES (?, ?)",
        ("Test Project", "C:/Projects/test_target")
    )
    conn.commit()
    
    cursor.execute("SELECT * FROM projects WHERE name = ?", ("Test Project",))
    project = cursor.fetchone()
    conn.close()
    
    assert project is not None
    assert project["name"] == "Test Project"
    assert project["root_path"] == "C:/Projects/test_target"

def test_foreign_key_constraint():
    """Test that foreign keys are enforced and block orphan records."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Attempt to insert a scan for a project_id (999) that does not exist
    with pytest.raises(sqlite3.IntegrityError):
        cursor.execute(
            "INSERT INTO scans (project_id, status) VALUES (?, ?)",
            (999, "queued")
        )
        conn.commit()
        
    conn.close()