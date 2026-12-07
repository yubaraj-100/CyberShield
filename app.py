"""CyberShield local REST API and offline web dashboard (Flask)."""
import logging
import os
import secrets
import sqlite3
from datetime import timedelta

from flask import Flask, g, jsonify, render_template, request

from auth import auth_bp, require_login
from db import get_db_connection, init_db
from health import collect_health
from services import ServiceError, register_project, start_scan

logger = logging.getLogger("cybershield")

app = Flask(__name__)
app.config.setdefault("GUARD_LOGGING_ENABLED", True)
app.config.setdefault("AUTH_REQUIRED", True)
app.config.setdefault("AUTH_SETUP_ALLOWED", True)
app.config.setdefault("LOGIN_MAX_FAILURES", 5)
app.config.setdefault("LOGIN_FAILURE_WINDOW_S", 300)
app.config.setdefault("SESSION_COOKIE_HTTPONLY", True)
app.config.setdefault("SESSION_COOKIE_SAMESITE", "Lax")
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)
# CSRF needs a secret key. In production set CYBERSHIELD_SECRET_KEY so the key
# survives a restart; otherwise a fresh local key is generated each run.
app.config["SECRET_KEY"] = os.environ.get("CYBERSHIELD_SECRET_KEY") or secrets.token_hex(32)
app.config["WTF_CSRF_ENABLED"] = True
app.config["WTF_CSRF_TIME_LIMIT"] = None  # a long local demo must not expire mid-use

# Explicit, local-only escape hatch for scripted API use. The login gate is on
# by default; anyone who can set environment variables on this machine can
# already read the database directly, so this does not widen the real trust
# boundary. It is documented in the README and never enabled automatically.
if os.environ.get("CYBERSHIELD_AUTH_DISABLED") == "1":
    app.config["AUTH_REQUIRED"] = False


def get_db():
    """One database connection per request, shared by the middleware and the route."""
    if "db" not in g:
        g.db = get_db_connection()
    return g.db


@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


@app.before_request
def security_guard_middleware():
    """Log API requests to guard_events. A logging failure never blocks the request."""
    if (
        not app.config["GUARD_LOGGING_ENABLED"]
        or request.path == "/health"
        or request.path in ("/login", "/logout", "/setup")
        or request.path.startswith("/static/")
    ):
        return None

    project_id = None
    parts = request.path.split("/")
    if len(parts) > 3 and parts[1] == "api" and parts[2] == "projects" and parts[3].isdigit():
        project_id = int(parts[3])

    try:
        conn = get_db()
        with conn:  # commits right away, so no write lock is kept
            conn.execute(
                """INSERT INTO guard_events
                   (project_id, event_type, action, source_ip, method, path, detail)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    project_id,
                    "api_access",
                    "logged",
                    request.remote_addr or "127.0.0.1",
                    request.method,
                    request.path,  # path only: no query string, body or cookies
                    "Request logged by local security guard",
                ),
            )
    except sqlite3.Error:
        logger.exception("Guard logging failed")
    return None


@app.after_request
def add_security_headers(response):
    """Defence in depth for the login page, dashboard and API."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'none'",
    )
    if not request.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/health", methods=["GET"])
def health_check():
    """Health status for scripts (JSON) and people (HTML page).

    A browser sends ``Accept: text/html`` and gets the status page. Scripts
    without that header, or any request with ``?format=json``, get JSON.
    """
    report = collect_health()
    wants_html = request.args.get("format") != "json" and (
        request.args.get("format") == "html"
        or request.accept_mimetypes["text/html"]
        > request.accept_mimetypes["application/json"]
    )
    status_code = 503 if report["status"] == "fault" else 200
    if wants_html:
        return render_template("health.html", health=report), status_code
    return jsonify(report), status_code


@app.route("/api/projects", methods=["POST"])
def create_project():
    """Register a new project target."""
    data = request.get_json(silent=True) or {}
    try:
        project = register_project(
            get_db(),
            data.get("name"),
            data.get("root_path"),
        )
    except ServiceError as error:
        return jsonify({"error": str(error)}), error.status_code
    return jsonify(project), 201


@app.route("/api/projects/<int:project_id>/scans", methods=["POST"])
def api_start_scan(project_id):
    """Trigger a new security scan for a project."""
    data = request.get_json(silent=True) or {}
    try:
        result = start_scan(
            get_db(), project_id,
            network_checks_allowed=bool(data.get("network_checks_allowed", False)),
        )
    except ServiceError as error:
        return jsonify({"error": str(error)}), error.status_code
    status_code = 500 if result["status"] == "failed" else 200
    return jsonify(result), status_code


@app.route("/api/scans/<int:scan_id>/findings", methods=["GET"])
def get_findings(scan_id):
    """Retrieve security findings for a scan."""
    conn = get_db()
    scan = conn.execute("SELECT id FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if scan is None:
        return jsonify({"error": "Scan not found"}), 404
    rows = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
    return jsonify({"scan_id": scan_id, "findings": [dict(r) for r in rows]}), 200


# Auth and dashboard are registered after the helpers above exist, and use the
# same services and database connection helper.
app.register_blueprint(auth_bp)
from dashboard import dashboard_bp  # noqa: E402  (avoids a circular import)

app.register_blueprint(dashboard_bp)
app.before_request(require_login)


if __name__ == "__main__":
    init_db()
    # Strict local binding. Debug mode only if you explicitly ask for it:
    #   set CYBERSHIELD_DEBUG=1
    debug = os.environ.get("CYBERSHIELD_DEBUG") == "1"
    app.run(host="127.0.0.1", port=5000, debug=debug)
