import pytest

import db
from app import app


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", False)
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def project_id(tmp_path):
    conn = db.get_db_connection()
    try:
        cur = conn.execute(
            "INSERT INTO projects (name, root_path) VALUES (?, ?)",
            ("Guard demo", str(tmp_path)),
        )
        pid = cur.lastrowid
        conn.commit()
    finally:
        conn.close()
    return pid


def _settings(pid):
    conn = db.get_db_connection()
    try:
        return dict(conn.execute(
            "SELECT * FROM breaker_settings WHERE project_id = ?", (pid,)
        ).fetchone())
    finally:
        conn.close()


def _event(pid, event_type, rule_id, action="logged", path="/probe"):
    conn = db.get_db_connection()
    try:
        conn.execute(
            """INSERT INTO guard_events
               (project_id, event_type, action, source_ip, method, path, rule_id, detail)
               VALUES (?, ?, ?, '127.0.0.1', 'GET', ?, ?, 'test event')""",
            (pid, event_type, action, path, rule_id),
        )
        conn.commit()
    finally:
        conn.close()


def test_events_page_marks_high_risk_rows_and_filters(client, project_id):
    _event(project_id, "suspicious_request", "path_traversal")
    _event(project_id, "suspicious_request", "scanner_user_agent")
    _event(project_id, "api_access", None)

    page = client.get("/events")
    assert page.status_code == 200
    assert b"risk-critical" in page.data
    assert b"PATH TRAVERSAL" in page.data
    assert b"risk-medium" in page.data
    assert b"risk-info" in page.data

    critical = client.get("/events?risk=critical")
    assert critical.status_code == 200
    assert b"PATH TRAVERSAL" in critical.data
    assert b"AUTOMATED SCANNER" not in critical.data

    fallback = client.get("/events?risk=not-a-level")
    assert fallback.status_code == 200
    assert b"PATH TRAVERSAL" in fallback.data
    assert b"AUTOMATED SCANNER" in fallback.data


def _post(client, pid, data):
    return client.post(f"/guard/{pid}", data=data, follow_redirects=True)


def test_guard_index_redirects_to_first_project(client, project_id):
    response = client.get("/guard", follow_redirects=True)
    assert response.status_code == 200
    assert b"Guard &amp; Shield Breaker" in response.data
    assert b"Shield Breaker master switch" in response.data


def test_manual_trip_and_reset_from_dashboard(client, project_id):
    page = client.get(f"/guard/{project_id}")
    assert page.status_code == 200

    tripped = _post(client, project_id, {"trip": "Manual trip (close the site)"})
    assert tripped.status_code == 200
    assert _settings(project_id)["state"] == "open"
    assert b"Site closed" in tripped.data

    reset = _post(client, project_id, {"reset": "Manual reset (reopen the site)"})
    assert reset.status_code == 200
    assert _settings(project_id)["state"] == "closed"


def test_settings_can_be_saved_from_dashboard(client, project_id):
    form = {
        "enabled": "y",
        "mode": "block",
        "ip_limit_requests": "5",
        "ip_limit_window_s": "10",
        "ip_block_s": "60",
        "site_max_rps": "20",
        "site_max_connections": "50",
        "site_max_latency_ms": "2000",
        "sustain_s": "3",
        "cooldown_initial_s": "15",
        "cooldown_max_s": "120",
        "allowlist": "192.168.1.10\n10.0.0.0/8",
        "submit": "Save Guard settings",
    }
    response = _post(client, project_id, form)
    assert response.status_code == 200
    settings = _settings(project_id)
    assert settings["enabled"] == 1
    assert settings["mode"] == "block"
    assert settings["ip_limit_requests"] == 5
    assert "192.168.1.10" in settings["allowlist"]


def test_invalid_cooldown_combination_is_a_form_error_not_a_500(client, project_id):
    assert client.get(f"/guard/{project_id}").status_code == 200  # create settings row
    form = {
        "enabled": "y",
        "mode": "block",
        "ip_limit_requests": "5",
        "ip_limit_window_s": "10",
        "ip_block_s": "60",
        "site_max_rps": "20",
        "site_max_connections": "50",
        "site_max_latency_ms": "2000",
        "sustain_s": "3",
        "cooldown_initial_s": "300",
        "cooldown_max_s": "30",
        "allowlist": "",
        "submit": "Save Guard settings",
    }
    before = _settings(project_id)
    response = _post(client, project_id, form)
    assert response.status_code == 200
    assert b"Maximum cooldown must be at least" in response.data
    after = _settings(project_id)
    assert before["cooldown_initial_s"] == after["cooldown_initial_s"]
    assert before["cooldown_max_s"] == after["cooldown_max_s"]
