import pytest

import db
from app import app
from reports import compare_scans, scan_report_markdown


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", False)
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def scan_ids(tmp_path):
    conn = db.get_db_connection()
    try:
        cur = conn.execute(
            "INSERT INTO projects (name, root_path) VALUES (?, ?)",
            ("Report project", str(tmp_path)),
        )
        project_id = cur.lastrowid

        def make_scan(status):
            cur = conn.execute(
                "INSERT INTO scans (project_id, status) VALUES (?, ?)",
                (project_id, status),
            )
            return cur.lastrowid

        old_id = make_scan("completed")
        new_id = make_scan("completed")
        tools = {}
        for scan_id in (old_id, new_id):
            tools[scan_id] = conn.execute(
                """INSERT INTO scan_tool_results
                   (scan_id, tool_name, state) VALUES (?, ?, 'succeeded')""",
                (scan_id, "test-tool"),
            ).lastrowid

        def add_finding(scan_id, fingerprint, title):
            tool = tools[scan_id]
            conn.execute(
                """INSERT INTO findings
                   (scan_id, tool_result_id, fingerprint, category, title, severity, verification,
                    file_path, description, evidence_redacted)
                   VALUES (?, ?, ?, 'code', ?, 'high', 'suspected', 'bad.py', ?, ?)""",
                (scan_id, tool, fingerprint, title, "Issue on bad.py", "code: [REDACTED]"),
            )

        add_finding(old_id, "fixed-one", "Fixed issue")
        add_finding(old_id, "still-one", "Still there")
        add_finding(new_id, "still-one", "Still there")
        add_finding(new_id, "new-one", "New issue")
        conn.commit()
    finally:
        conn.close()
    return project_id, old_id, new_id


def test_compare_scans_classifies_findings(scan_ids):
    _project_id, old_id, new_id = scan_ids
    conn = db.get_db_connection()
    try:
        result = compare_scans(conn, old_id, new_id)
    finally:
        conn.close()
    assert [f["title"] for f in result["new"]] == ["New issue"]
    assert [f["title"] for f in result["fixed"]] == ["Fixed issue"]
    assert [f["title"] for f in result["persisting"]] == ["Still there"]


def test_markdown_report_hides_nothing_but_raw_secrets(scan_ids):
    _project_id, old_id, _new_id = scan_ids
    conn = db.get_db_connection()
    try:
        text = scan_report_markdown(conn, old_id)
    finally:
        conn.close()
    assert "# CyberShield scan report" in text
    assert "Fixed issue" in text
    assert "code: [REDACTED]" in text
    assert "AKIA" not in text


def test_report_and_compare_pages(client, scan_ids):
    project_id, old_id, new_id = scan_ids
    report = client.get(f"/scans/{old_id}/report.md")
    assert report.status_code == 200
    assert b"CyberShield scan report" in report.data
    assert report.headers["Content-Type"].count("charset") == 1

    compare = client.get(
        f"/projects/{project_id}/compare?old={old_id}&new={new_id}"
    )
    assert compare.status_code == 200
    assert b"New findings" in compare.data
    assert b"New issue" in compare.data


def test_compare_rejects_a_scan_from_another_project(client, scan_ids, tmp_path):
    project_id, old_id, _new_id = scan_ids
    conn = db.get_db_connection()
    try:
        other = conn.execute(
            "INSERT INTO projects (name, root_path) VALUES (?, ?)",
            ("Other project", str(tmp_path / "other")),
        ).lastrowid
        foreign_scan = conn.execute(
            "INSERT INTO scans (project_id, status) VALUES (?, 'completed')",
            (other,),
        ).lastrowid
        conn.commit()
    finally:
        conn.close()

    response = client.get(
        f"/projects/{project_id}/compare?old={old_id}&new={foreign_scan}"
    )
    assert response.status_code == 404
