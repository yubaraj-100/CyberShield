import sqlite3

import pytest

from db import get_db_connection


def test_project_insertion():
    """Test inserting a valid project and retrieving it."""
    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO projects (name, root_path) VALUES (?, ?)",
            ("Test Project", "C:/Projects/test_target"),
        )
        conn.commit()
        project = conn.execute(
            "SELECT * FROM projects WHERE name = ?", ("Test Project",)
        ).fetchone()
    finally:
        conn.close()

    assert project is not None
    assert project["name"] == "Test Project"
    assert project["root_path"] == "C:/Projects/test_target"


def test_foreign_key_constraint():
    """Foreign keys must be enforced and block orphan records."""
    conn = get_db_connection()
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO scans (project_id, status) VALUES (?, ?)",
                (999, "queued"),
            )
            conn.commit()
    finally:
        conn.close()