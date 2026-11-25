import engine
from db import get_db_connection
from engine import execute_scan
from scanner import run_pip_audit


def _create_scan(root_path):
    conn = get_db_connection()
    try:
        cursor = conn.execute(
            "INSERT INTO projects (name, root_path) VALUES (?, ?)", ("Test", str(root_path))
        )
        project_id = cursor.lastrowid
        cursor = conn.execute(
            "INSERT INTO scans (project_id, status) VALUES (?, ?)", (project_id, "queued")
        )
        scan_id = cursor.lastrowid
        conn.commit()
    finally:
        conn.close()
    return project_id, scan_id


def _read(query, params):
    conn = get_db_connection()
    try:
        return conn.execute(query, params).fetchall()
    finally:
        conn.close()


def test_scan_of_sample_project_completes_and_saves_findings(sample_project):
    project_id, scan_id = _create_scan(sample_project)
    execute_scan(scan_id, project_id, str(sample_project))

    scan = _read("SELECT status, files_scanned FROM scans WHERE id = ?", (scan_id,))[0]
    assert scan["status"] == "completed"
    assert scan["files_scanned"] == 1  # counted once, not once per tool

    tools = {r["tool_name"]: r["state"] for r in _read(
        "SELECT tool_name, state FROM scan_tool_results WHERE scan_id = ?", (scan_id,))}
    assert tools == {
        "bandit": "succeeded",
        "detect-secrets": "succeeded",
        "pip-audit": "skipped",
    }

    findings = _read("SELECT * FROM findings WHERE scan_id = ?", (scan_id,))
    assert len(findings) >= 1


def test_scan_of_missing_folder_is_failed_not_completed(tmp_path):
    missing = tmp_path / "does_not_exist"
    project_id, scan_id = _create_scan(missing)
    execute_scan(scan_id, project_id, str(missing))

    scan = _read("SELECT status FROM scans WHERE id = ?", (scan_id,))[0]
    assert scan["status"] == "failed"


def test_crashing_scanner_is_recorded_as_failed(sample_project, monkeypatch):
    def boom(path, options=None):
        raise RuntimeError("scanner exploded")

    monkeypatch.setattr(engine, "TOOLS", (("bandit", boom), ("pip-audit", run_pip_audit)))
    project_id, scan_id = _create_scan(sample_project)
    execute_scan(scan_id, project_id, str(sample_project))

    scan = _read("SELECT status FROM scans WHERE id = ?", (scan_id,))[0]
    assert scan["status"] == "failed"
    bandit = _read(
        "SELECT state FROM scan_tool_results WHERE scan_id = ? AND tool_name = ?",
        (scan_id, "bandit"),
    )[0]
    assert bandit["state"] == "failed"