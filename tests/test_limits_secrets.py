import pytest

import file_discovery
import secrets_scanner
from db import get_db_connection
from engine import execute_scan
from file_discovery import ProjectTooLarge, check_limits, discover_files
from secrets_scanner import run_secrets


def _create_scan(root_path):
    conn = get_db_connection()
    try:
        cur = conn.execute(
            "INSERT INTO projects (name, root_path) VALUES (?, ?)", ("Limits", str(root_path))
        )
        project_id = cur.lastrowid
        cur = conn.execute(
            "INSERT INTO scans (project_id, status) VALUES (?, ?)", (project_id, "queued")
        )
        scan_id = cur.lastrowid
        conn.commit()
    finally:
        conn.close()
    return project_id, scan_id


def test_check_limits_counts_files_and_ignores_excluded_dirs(sample_project):
    stats = check_limits(sample_project)
    assert stats["files"] == 1  # .venv is skipped


def test_check_limits_rejects_too_many_files(tmp_path, monkeypatch):
    for i in range(5):
        (tmp_path / f"f{i}.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(file_discovery, "MAX_FILES", 3)
    with pytest.raises(ProjectTooLarge):
        check_limits(tmp_path)


def test_bandit_refuses_oversized_project(sample_project, monkeypatch):
    import scanner

    monkeypatch.setattr(scanner, "discover_files", lambda _: (_ for _ in ()).throw(
        ProjectTooLarge("Project has more than 2000 files.")
    ))
    result = scanner.run_bandit(str(sample_project))
    assert result["state"] == "failed"
    assert "safety" in result["message"]


def test_secrets_scanner_finds_key_but_never_stores_raw_value(tmp_path):
    secret = "AKIA1234567890ABCDEF"
    (tmp_path / "config.py").write_text(f'key = "{secret}"\n', encoding="utf-8")

    result = run_secrets(str(tmp_path))
    assert result["state"] == "succeeded"
    assert len(result["findings"]) >= 1
    finding = result["findings"][0]
    assert finding["category"] == "secret"
    assert finding["severity"] == "high"
    assert finding["verification"] == "suspected"
    assert finding["evidence_redacted"] == "AWS Access Key: [REDACTED]"
    assert secret not in repr(result)


def test_secrets_scanner_ignores_excluded_folders(tmp_path):
    ignored = tmp_path / ".venv"
    ignored.mkdir()
    (ignored / "key.py").write_text('key = "AKIA1234567890ABCDEF"\n', encoding="utf-8")
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    result = run_secrets(str(tmp_path))
    assert result["state"] == "succeeded"
    assert all(f["file_path"] != ".venv/key.py" for f in result["findings"])


def test_scan_deduplicates_findings_and_persists_redacted_evidence(tmp_path, monkeypatch):
    secret = "AKIA1234567890ABCDEF"
    (tmp_path / "config.py").write_text(f'key = "{secret}"\n', encoding="utf-8")

    def fake_finding(_path, _options=None):
        return {
            "state": "succeeded",
            "message": None,
            "version": "test",
            "files_scanned": 1,
            "findings": [{
                "fingerprint": "same-fingerprint",
                "category": "secret",
                "title": "Possible secret",
                "severity": "high",
                "verification": "suspected",
                "file_path": "config.py",
                "line_number": 1,
                "rule_id": "test",
                "description": "d",
                "evidence_redacted": "secret: [REDACTED]",
                "recommendation": "r",
            }],
        }

    monkeypatch.setattr(secrets_scanner, "run_secrets", lambda _: fake_finding())
    monkeypatch.setattr(
        "engine.TOOLS",
        (("detect-secrets", fake_finding), ("detect-secrets-2", fake_finding)),
    )
    project_id, scan_id = _create_scan(tmp_path)
    execute_scan(scan_id, project_id, str(tmp_path))

    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
        assert len(rows) == 1
        assert rows[0]["evidence_redacted"] == "secret: [REDACTED]"
        assert secret not in repr([dict(r) for r in rows])
    finally:
        conn.close()


def test_discover_files_ignores_a_symlink_outside_the_project(tmp_path):
    outside = tmp_path.parent / "outside_secret.py"
    outside.write_text('key = "AKIA1234567890ABCDEF"\n', encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("print('hello')\n", encoding="utf-8")
    try:
        (project / "linked.py").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("This filesystem does not allow creating symlinks.")

    files, stats = discover_files(project)
    assert stats["files"] == 1
    assert all(path.name != "linked.py" for path in files)


def test_secrets_scanner_uses_project_relative_nested_paths(tmp_path):
    nested = tmp_path / "src"
    nested.mkdir()
    nested.joinpath("config.py").write_text(
        'key = "AKIA1234567890ABCDEF"\n', encoding="utf-8"
    )
    result = run_secrets(str(tmp_path))
    assert result["state"] == "succeeded"
    assert any(f["file_path"] == "src/config.py" for f in result["findings"])
