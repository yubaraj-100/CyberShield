"""Shared application actions used by both the REST API and the dashboard.

Keeping these rules in one place means a scan started from a browser obeys the
exact same path validation and honest-status rules as a scan started from the API.
"""
import logging
import sqlite3

from engine import execute_scan
from pathsafe import PathNotAllowed, validate_project_path

logger = logging.getLogger("cybershield")


class ServiceError(Exception):
    status_code = 400


class ProjectNotFound(ServiceError):
    status_code = 404


class ProjectSaveError(ServiceError):
    status_code = 409


class DatabaseError(ServiceError):
    status_code = 500


def register_project(conn, name, root_path):
    """Validate and save a new project. Returns a plain dictionary."""
    if (
        not isinstance(name, str)
        or not isinstance(root_path, str)
        or not name.strip()
        or not root_path.strip()
    ):
        raise ServiceError("Missing or invalid 'name' or 'root_path'")
    name = name.strip()
    if len(name) > 100:
        raise ServiceError("'name' must be 100 characters or fewer")

    try:
        safe_path = str(validate_project_path(root_path))
    except PathNotAllowed as error:
        raise ServiceError(str(error)) from error

    try:
        with conn:
            cursor = conn.execute(
                "INSERT INTO projects (name, root_path) VALUES (?, ?)",
                (name, safe_path),
            )
    except sqlite3.IntegrityError as error:
        raise ProjectSaveError(
            "Project could not be saved (duplicate path or invalid data)"
        ) from error
    except sqlite3.Error as error:
        logger.exception("Could not create project")
        raise DatabaseError("Internal database error") from error

    return {"id": cursor.lastrowid, "name": name, "root_path": safe_path}


def start_scan(conn, project_id, network_checks_allowed=False):
    """Create and run one scan. A crashed scanner is reported, never hidden."""
    project = conn.execute(
        "SELECT root_path FROM projects WHERE id = ?", (project_id,)
    ).fetchone()
    if project is None:
        raise ProjectNotFound("Project not found")

    try:
        safe_path = str(validate_project_path(project["root_path"]))
    except PathNotAllowed as error:
        raise ServiceError(f"Project folder is no longer valid: {error}") from error

    try:
        with conn:
            cursor = conn.execute(
                "INSERT INTO scans (project_id, status, network_checks_allowed) "
                "VALUES (?, ?, ?)",
                (project_id, "queued", 1 if network_checks_allowed else 0),
            )
        scan_id = cursor.lastrowid
    except sqlite3.Error as error:
        logger.exception("Could not create scan")
        raise DatabaseError("Internal database error") from error

    try:
        execute_scan(scan_id, project_id, safe_path)
    except Exception:
        logger.exception("Scan %s crashed", scan_id)
        return {
            "scan_id": scan_id,
            "status": "failed",
            "error": "Scan failed. See the server log.",
        }

    row = conn.execute("SELECT status FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return {
        "scan_id": scan_id,
        "status": row["status"] if row else "unknown",
    }


def current_finding_status(conn, finding_id):
    """Latest status from the history table, or 'open' for a brand-new finding."""
    row = conn.execute(
        "SELECT status FROM finding_status_history WHERE finding_id = ? "
        "ORDER BY id DESC LIMIT 1",
        (finding_id,),
    ).fetchone()
    return row["status"] if row else "open"


def set_finding_status(conn, finding_id, status, note):
    """Append a status/ remediation note. Never overwrite history."""
    allowed = {"open", "in_progress", "resolved", "accepted_risk"}
    if status not in allowed:
        raise ServiceError("Unknown finding status.")
    note = (note or "").strip()
    if len(note) > 2000:
        raise ServiceError("Note is too long (maximum 2000 characters).")
    with conn:
        conn.execute(
            "INSERT INTO finding_status_history (finding_id, status, note) VALUES (?, ?, ?)",
            (finding_id, status, note or None),
        )
