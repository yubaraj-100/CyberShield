"""CyberShield local REST API (Flask)."""
import logging
import os
import sqlite3

from flask import Flask, g, jsonify, request

from db import get_db_connection, init_db
from engine import execute_scan
from pathsafe import PathNotAllowed, validate_project_path

logger = logging.getLogger("cybershield")

app = Flask(__name__)
app.config.setdefault("GUARD_LOGGING_ENABLED", True)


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
    if not app.config["GUARD_LOGGING_ENABLED"] or request.path == "/health":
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


@app.route("/health", methods=["GET"])
def health_check():
    """Local health check endpoint for CyberShield."""
    return jsonify({"status": "healthy", "tool": "CyberShield"}), 200


@app.route("/api/projects", methods=["POST"])
def create_project():
    """Register a new project target."""
    data = request.get_json(silent=True) or {}
    name = data.get("name")
    root_path = data.get("root_path")

    if (
        not isinstance(name, str)
        or not isinstance(root_path, str)
        or not name.strip()
        or not root_path.strip()
    ):
        return jsonify({"error": "Missing or invalid 'name' or 'root_path'"}), 400
    name = name.strip()
    if len(name) > 100:
        return jsonify({"error": "'name' must be 100 characters or fewer"}), 400

    try:
        safe_path = str(validate_project_path(root_path))
    except PathNotAllowed as error:
        return jsonify({"error": str(error)}), 400

    conn = get_db()
    try:
        with conn:
            cursor = conn.execute(
                "INSERT INTO projects (name, root_path) VALUES (?, ?)",
                (name, safe_path),
            )
        project_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        return jsonify({"error": "Project could not be saved (duplicate path or invalid data)"}), 409
    except sqlite3.Error:
        logger.exception("Could not create project")
        return jsonify({"error": "Internal database error"}), 500

    return jsonify({"id": project_id, "name": name, "root_path": safe_path}), 201


@app.route("/api/projects/<int:project_id>/scans", methods=["POST"])
def start_scan(project_id):
    """Trigger a new security scan for a project."""
    conn = get_db()
    project = conn.execute(
        "SELECT root_path FROM projects WHERE id = ?", (project_id,)
    ).fetchone()
    if project is None:
        return jsonify({"error": "Project not found"}), 404

    # The folder may have changed since registration, so check it again.
    try:
        safe_path = str(validate_project_path(project["root_path"]))
    except PathNotAllowed as error:
        return jsonify({"error": f"Project folder is no longer valid: {error}"}), 400

    try:
        with conn:
            cursor = conn.execute(
                "INSERT INTO scans (project_id, status) VALUES (?, ?)",
                (project_id, "queued"),
            )
        scan_id = cursor.lastrowid
    except sqlite3.Error:
        logger.exception("Could not create scan")
        return jsonify({"error": "Internal database error"}), 500

    # The scan runs on its own connections, after our write is committed.
    try:
        execute_scan(scan_id, project_id, safe_path)
    except Exception:  # reported as a FAILURE, never as success
        logger.exception("Scan %s crashed", scan_id)
        return jsonify({"scan_id": scan_id, "status": "failed",
                        "error": "Scan failed. See the server log."}), 500

    row = conn.execute("SELECT status FROM scans WHERE id = ?", (scan_id,)).fetchone()
    status = row["status"] if row else "unknown"
    return jsonify({"scan_id": scan_id, "status": status}), 200


@app.route("/api/scans/<int:scan_id>/findings", methods=["GET"])
def get_findings(scan_id):
    """Retrieve security findings for a scan."""
    conn = get_db()
    scan = conn.execute("SELECT id FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if scan is None:
        return jsonify({"error": "Scan not found"}), 404
    rows = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
    return jsonify({"scan_id": scan_id, "findings": [dict(r) for r in rows]}), 200


if __name__ == "__main__":
    init_db()
    # Strict local binding. Debug mode only if you explicitly ask for it:
    #   set CYBERSHIELD_DEBUG=1
    debug = os.environ.get("CYBERSHIELD_DEBUG") == "1"
    app.run(host="127.0.0.1", port=5000, debug=debug)