import json
from types import SimpleNamespace

import scanner
from db import get_db_connection
from scanner import run_pip_audit


def test_dependency_scan_is_skipped_without_explicit_opt_in(tmp_path):
    result = run_pip_audit(str(tmp_path))
    assert result["state"] == "skipped"
    assert "opt-in" in result["message"].lower()


def test_dependency_scan_needs_requirements_file(tmp_path):
    result = run_pip_audit(
        str(tmp_path), {"network_checks_allowed": True}
    )
    assert result["state"] == "skipped"
    assert "requirements.txt" in result["message"]


def test_dependency_scan_uses_safe_options_and_normalizes_vulns(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("oldlib==1.0\n", encoding="utf-8")
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps({
                "dependencies": [{
                    "name": "oldlib",
                    "version": "1.0",
                    "vulns": [{
                        "id": "VULN-123",
                        "description": "Remote code execution in oldlib.",
                        "fix_versions": ["1.1"],
                    }],
                }]
            }),
            stderr="",
        )

    monkeypatch.setattr(scanner.subprocess, "run", fake_run)
    result = run_pip_audit(str(tmp_path), {"network_checks_allowed": True})

    assert result["state"] == "succeeded"
    assert "--disable-pip" in captured["command"]
    assert "--no-deps" in captured["command"]
    assert "--fix" not in captured["command"]
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["category"] == "dependency"
    assert finding["severity"] == "medium"
    assert finding["verification"] == "suspected"
    assert finding["rule_id"] == "VULN-123"
    assert "Upgrade to 1.1" in finding["description"]


def test_dependency_scan_failure_is_never_clean(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("oldlib==1.0\n", encoding="utf-8")

    def fake_run(command, **kwargs):
        return SimpleNamespace(returncode=2, stdout="", stderr="network down")

    monkeypatch.setattr(scanner.subprocess, "run", fake_run)
    result = run_pip_audit(str(tmp_path), {"network_checks_allowed": True})
    assert result["state"] == "failed"
    assert result["findings"] == []


def test_scan_records_network_opt_in(tmp_path, sample_project):
    from services import start_scan

    conn = get_db_connection()
    try:
        cur = conn.execute(
            "INSERT INTO projects (name, root_path) VALUES (?, ?)",
            ("Network flag", str(sample_project)),
        )
        project_id = cur.lastrowid
        conn.commit()
    finally:
        conn.close()

    conn = get_db_connection()
    try:
        start_scan(conn, project_id, network_checks_allowed=True)
        row = conn.execute(
            "SELECT network_checks_allowed FROM scans WHERE project_id = ?",
            (project_id,),
        ).fetchone()
        assert row["network_checks_allowed"] == 1
    finally:
        conn.close()
