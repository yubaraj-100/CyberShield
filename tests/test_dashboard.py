import pytest

import db
from app import app


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", False)
    monkeypatch.setitem(app.config, "GUARD_LOGGING_ENABLED", True)
    with app.test_client() as test_client:
        yield test_client


def _count(table):
    conn = db.get_db_connection()
    try:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        conn.close()


def _add_project(client, name, path):
    return client.post(
        "/projects",
        data={"name": name, "root_path": str(path)},
        follow_redirects=True,
    )


def test_index_and_projects_pages_render(client):
    assert client.get("/").status_code == 200
    response = client.get("/projects")
    assert response.status_code == 200
    assert b"Add a project" in response.data


def test_forms_include_csrf_token_by_default(monkeypatch):
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
    with app.test_client() as client:
        response = client.get("/projects")
        assert b'name="csrf_token"' in response.data


def test_post_without_csrf_token_is_rejected(monkeypatch, tmp_path):
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    with app.test_client() as client:
        before = _count("projects")
        client.post("/projects", data={"name": "No token", "root_path": str(tmp_path)})
        assert _count("projects") == before
        response = client.post(
            "/projects", data={"name": "No token", "root_path": str(tmp_path)}
        )
        assert b"CSRF" in response.data or b"csrf" in response.data


def test_project_can_be_added_and_scanned_from_browser(client, sample_project):
    response = _add_project(client, "Browser project", sample_project)
    assert response.status_code == 200
    assert b"Browser project" in response.data

    conn = db.get_db_connection()
    project_id = conn.execute(
        "SELECT id FROM projects WHERE name = ?", ("Browser project",)
    ).fetchone()[0]
    conn.close()

    page = client.get(f"/projects/{project_id}")
    assert page.status_code == 200
    assert b"Start security scan" in page.data

    scan_response = client.post(f"/projects/{project_id}", follow_redirects=True)
    assert scan_response.status_code == 200
    assert b"Scanner results" in scan_response.data
    assert b"eval" in scan_response.data or b"Findings" in scan_response.data


def test_finding_detail_and_status_history(client, sample_project):
    _add_project(client, "Findings project", sample_project)
    conn = db.get_db_connection()
    project_id = conn.execute(
        "SELECT id FROM projects WHERE name = ?", ("Findings project",)
    ).fetchone()[0]
    conn.close()

    client.post(f"/projects/{project_id}")
    conn = db.get_db_connection()
    finding_id = conn.execute("SELECT id FROM findings LIMIT 1").fetchone()[0]
    conn.close()

    detail = client.get(f"/findings/{finding_id}")
    assert detail.status_code == 200
    assert b"Status and remediation notes" in detail.data

    saved = client.post(
        f"/findings/{finding_id}",
        data={"status": "in_progress", "note": "Fixing the eval call."},
        follow_redirects=True,
    )
    assert saved.status_code == 200
    assert b"Fixing the eval call." in saved.data

    conn = db.get_db_connection()
    row = conn.execute(
        "SELECT status, note FROM finding_status_history WHERE finding_id = ?",
        (finding_id,),
    ).fetchone()
    conn.close()
    assert row["status"] == "in_progress"
    assert row["note"] == "Fixing the eval call."


def test_project_name_is_escaped_and_page_is_offline(client, tmp_path):
    response = _add_project(client, "<script>alert(1)</script>", tmp_path)
    assert b"<script>alert(1)</script>" not in response.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in response.data
    assert b"https://" not in response.data
    assert b"http://" not in response.data
