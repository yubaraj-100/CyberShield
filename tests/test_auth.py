import pytest

import auth
import auth_local
import auth_windows
from app import app


@pytest.fixture(autouse=True)
def clear_login_attempts():
    auth._LOGIN_FAILURES.clear()
    yield
    auth._LOGIN_FAILURES.clear()


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", False)
    monkeypatch.setitem(app.config, "AUTH_REQUIRED", True)
    with app.test_client() as test_client:
        yield test_client


def test_health_stays_public_but_dashboard_requires_login(client):
    assert client.get("/health").status_code == 200
    response = client.get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_login_page_renders(client):
    response = client.get("/login?suggested=1")
    assert response.status_code == 200
    assert b"Sign in to CyberShield" in response.data
    assert b"Microsoft-account" in response.data
    assert b"First-time setup" in response.data


def test_local_password_is_hashed_and_verifies(client):
    canonical = auth_local.set_local_password(
        "DELL\\student", "correct horse battery staple"
    )
    credential = auth_local.get_credential()
    assert canonical == "DELL\\student"
    assert credential["username"] == "DELL\\student"
    assert credential["password_hash"].startswith("pbkdf2_sha256$")
    assert "correct horse battery staple" not in credential["password_hash"]
    assert auth_local.verify_password(
        "correct horse battery staple", credential["password_hash"]
    )
    assert not auth_local.verify_password("wrong", credential["password_hash"])


def test_local_login_uses_the_hash_without_calling_windows(client, monkeypatch):
    auth_local.set_local_password("DELL\\student", "correct horse battery staple")

    def unexpected_windows_call(username, password):
        raise AssertionError("Windows must not be called when a local credential exists")

    monkeypatch.setattr(
        auth_windows, "verify_windows_credentials", unexpected_windows_call
    )
    response = client.post(
        "/login",
        data={"username": "student", "password": "correct horse battery staple"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert response.request.path == "/"
    with client.session_transaction() as session:
        assert session["windows_user"] == "DELL\\student"


def test_local_login_rejects_another_username(client, monkeypatch):
    auth_local.set_local_password("DELL\\student", "correct horse battery staple")
    monkeypatch.setattr(
        auth_windows,
        "verify_windows_credentials",
        lambda username, password: (True, "DELL\\other", None),
    )
    response = client.post(
        "/login",
        data={"username": "other", "password": "correct horse battery staple"},
        follow_redirects=True,
    )
    assert b"Invalid username or password." in response.data
    with client.session_transaction() as session:
        assert "windows_user" not in session


def test_setup_creates_a_hashed_local_password(client):
    response = client.get("/setup")
    assert response.status_code == 200
    assert b"Create a CyberShield local password" in response.data

    response = client.post(
        "/setup",
        data={
            "username": "DELL\\student",
            "new_password": "a long local passphrase",
            "confirm_password": "a long local passphrase",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert response.request.path == "/login"
    assert b"Local password created" in response.data

    credential = auth_local.get_credential()
    assert credential["username"] == "DELL\\student"
    assert "a long local passphrase" not in credential["password_hash"]
    assert auth_local.verify_password(
        "a long local passphrase", credential["password_hash"]
    )

    # Setup is a one-time route once a credential exists.
    assert client.get("/setup").status_code == 404


def test_setup_rejects_a_short_password(client):
    response = client.post(
        "/setup",
        data={
            "username": "DELL\\student",
            "new_password": "short",
            "confirm_password": "short",
        },
    )
    assert response.status_code == 200
    assert auth_local.get_credential() is None


def test_setup_rejects_a_non_loopback_client(client):
    response = client.get("/setup", environ_base={"REMOTE_ADDR": "192.0.2.10"})
    assert response.status_code == 403


def test_setup_link_disappears_once_configured(client):
    auth_local.set_local_password("DELL\\student", "correct horse battery staple")
    response = client.get("/login")
    assert b"First-time setup" not in response.data


def test_login_page_has_security_headers(client):
    response = client.get("/login")
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["Cache-Control"] == "no-store"


def test_login_page_includes_a_csrf_token(monkeypatch):
    monkeypatch.setitem(app.config, "AUTH_REQUIRED", True)
    monkeypatch.setitem(app.config, "WTF_CSRF_ENABLED", True)
    with app.test_client() as test_client:
        response = test_client.get("/login")
    assert response.status_code == 200
    assert b'name="csrf_token"' in response.data


def test_api_requires_authentication(client):
    response = client.post(
        "/api/projects", json={"name": "Blocked", "root_path": "C:\\Blocked"}
    )
    assert response.status_code == 401
    assert response.get_json()["error"] == "Authentication required"


def test_successful_windows_login_creates_a_session(client, monkeypatch):
    monkeypatch.setattr(
        auth_windows,
        "verify_windows_credentials",
        lambda username, password: (True, "DELL\\student", None),
    )

    response = client.post(
        "/login",
        data={"username": "student", "password": "correct horse battery staple"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"Signed in as DELL\\student" in response.data
    assert response.request.path == "/"

    with client.session_transaction() as session:
        assert session["windows_user"] == "DELL\\student"
        assert "password" not in session


def test_bad_windows_password_is_rejected(client, monkeypatch):
    monkeypatch.setattr(
        auth_windows,
        "verify_windows_credentials",
        lambda username, password: (False, None, "Invalid Windows username or password."),
    )

    response = client.post(
        "/login",
        data={"username": "student", "password": "wrong"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"Invalid Windows username or password." in response.data
    with client.session_transaction() as session:
        assert "windows_user" not in session


@pytest.mark.parametrize("target", ["/projects", "/scan/1?show=all"])
def test_safe_next_url_allows_local_paths(target):
    assert auth.safe_next_url(target) == target


@pytest.mark.parametrize(
    "target",
    [
        None,
        "",
        "https://evil.example",
        "//evil.example",
        "/\\evil.example",
        "/\r\nSet-Cookie: injected=1",
    ],
)
def test_safe_next_url_rejects_anything_else(target):
    assert auth.safe_next_url(target) is None


def test_login_redirects_to_a_safe_next_path(client, monkeypatch):
    monkeypatch.setattr(
        auth_windows,
        "verify_windows_credentials",
        lambda username, password: (True, "DELL\\student", None),
    )
    response = client.post(
        "/login?next=/projects",
        data={"username": "student", "password": "ok"},
    )
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/projects")


def test_login_does_not_redirect_to_an_external_site(client, monkeypatch):
    monkeypatch.setattr(
        auth_windows,
        "verify_windows_credentials",
        lambda username, password: (True, "DELL\\student", None),
    )
    response = client.post(
        "/login?next=https://evil.example",
        data={"username": "student", "password": "ok"},
    )
    assert response.status_code == 302
    assert response.headers["Location"] == "/"


def test_logout_clears_the_session(client, monkeypatch):
    monkeypatch.setattr(
        auth_windows,
        "verify_windows_credentials",
        lambda username, password: (True, "DELL\\student", None),
    )
    client.post("/login", data={"username": "student", "password": "ok"})

    response = client.post("/logout", follow_redirects=True)
    assert response.status_code == 200
    with client.session_transaction() as session:
        assert "windows_user" not in session


def test_repeated_failures_are_rate_limited(client, monkeypatch):
    monkeypatch.setitem(app.config, "LOGIN_MAX_FAILURES", 2)
    monkeypatch.setattr(
        auth_windows,
        "verify_windows_credentials",
        lambda username, password: (False, None, "Invalid Windows username or password."),
    )

    for _ in range(2):
        client.post("/login", data={"username": "student", "password": "wrong"})

    response = client.post(
        "/login", data={"username": "student", "password": "wrong"}
    )
    assert b"Too many failed attempts" in response.data
