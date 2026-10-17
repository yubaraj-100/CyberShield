from db import get_db_connection
from engine import execute_scan


def test_execute_scan_flow():
    """Executing a scan updates database statuses and handles execution flow."""
    conn = get_db_connection()
    try:
        cursor = conn.execute(
            "INSERT INTO projects (name, root_path) VALUES (?, ?)",
            ("Engine Test Project", "C:/Projects/dummy_target"),
        )
        project_id = cursor.lastrowid
        cursor = conn.execute(
            "INSERT INTO scans (project_id, status) VALUES (?, ?)",
            (project_id, "queued"),
        )
        scan_id = cursor.lastrowid
        conn.commit()
    finally:
        conn.close()

    execute_scan(scan_id, project_id, "C:/Projects/dummy_target")

    conn = get_db_connection()
    try:
        scan = conn.execute(
            "SELECT status, files_scanned FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        tool_results = conn.execute(
            "SELECT * FROM scan_tool_results WHERE scan_id = ?", (scan_id,)
        ).fetchall()
    finally:
        conn.close()

    assert scan is not None
    assert scan["status"] in ("completed", "completed_with_errors")
    assert len(tool_results) > 0