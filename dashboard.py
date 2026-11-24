"""Offline browser dashboard for CyberShield (Jinja templates + CSRF forms)."""
from flask import Blueprint, abort, flash, g, redirect, render_template, url_for

from db import get_db_connection
from forms import FindingStatusForm, ProjectForm, ScanForm
from services import (
    ServiceError,
    current_finding_status,
    register_project,
    set_finding_status,
    start_scan,
)

dashboard_bp = Blueprint("dashboard", __name__)


def _db():
    """Reuse the request's connection so the teardown handler can close it."""
    if "db" not in g:
        g.db = get_db_connection()
    return g.db


def _counts(conn):
    def count(table):
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    return {
        "projects": count("projects"),
        "scans": count("scans"),
        "findings": count("findings"),
        "events": count("guard_events"),
    }


@dashboard_bp.route("/")
def index():
    conn = _db()
    recent_scans = conn.execute(
        """SELECT s.id, s.status, s.created_at, s.files_scanned, p.name AS project_name
           FROM scans s JOIN projects p ON p.id = s.project_id
           ORDER BY s.id DESC LIMIT 8"""
    ).fetchall()
    return render_template(
        "index.html",
        counts=_counts(conn),
        recent_scans=recent_scans,
    )


@dashboard_bp.route("/projects", methods=["GET", "POST"])
def projects():
    conn = _db()
    form = ProjectForm()
    if form.validate_on_submit():
        try:
            project = register_project(conn, form.name.data, form.root_path.data)
            flash(f"Project '{project['name']}' was added.", "success")
            return redirect(url_for("dashboard.projects"))
        except ServiceError as error:
            form.root_path.errors.append(str(error))
    rows = conn.execute(
        """SELECT p.id, p.name, p.root_path, p.created_at,
                  (SELECT COUNT(*) FROM scans s WHERE s.project_id = p.id) AS scan_count
           FROM projects p ORDER BY p.id DESC"""
    ).fetchall()
    return render_template("projects.html", form=form, projects=rows)


@dashboard_bp.route("/projects/<int:project_id>", methods=["GET", "POST"])
def project(project_id):
    conn = _db()
    row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if row is None:
        abort(404)

    form = ScanForm()
    if form.validate_on_submit():
        try:
            result = start_scan(
                conn, project_id,
                network_checks_allowed=bool(form.allow_network.data),
            )
            flash(f"Scan #{result['scan_id']} finished with status: {result['status']}.", "info")
            return redirect(url_for("dashboard.scan", scan_id=result["scan_id"]))
        except ServiceError as error:
            flash(str(error), "error")

    scans = conn.execute(
        "SELECT * FROM scans WHERE project_id = ? ORDER BY id DESC", (project_id,)
    ).fetchall()
    return render_template("project.html", project=row, scans=scans, form=form)


@dashboard_bp.route("/scans/<int:scan_id>")
def scan(scan_id):
    conn = _db()
    row = conn.execute(
        """SELECT s.*, p.name AS project_name
           FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = ?""",
        (scan_id,),
    ).fetchone()
    if row is None:
        abort(404)

    tools = conn.execute(
        "SELECT * FROM scan_tool_results WHERE scan_id = ? ORDER BY id", (scan_id,)
    ).fetchall()
    findings = conn.execute(
        """SELECT * FROM findings WHERE scan_id = ?
           ORDER BY CASE severity
               WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3
               WHEN 'low' THEN 4 ELSE 5 END, id""",
        (scan_id,),
    ).fetchall()
    statuses = {f["id"]: current_finding_status(conn, f["id"]) for f in findings}
    return render_template(
        "scan.html", scan=row, tools=tools, findings=findings, statuses=statuses
    )


@dashboard_bp.route("/findings/<int:finding_id>", methods=["GET", "POST"])
def finding(finding_id):
    conn = _db()
    row = conn.execute(
        """SELECT f.*, s.id AS scan_id, p.id AS project_id, p.name AS project_name
           FROM findings f
           JOIN scans s ON s.id = f.scan_id
           JOIN projects p ON p.id = s.project_id
           WHERE f.id = ?""",
        (finding_id,),
    ).fetchone()
    if row is None:
        abort(404)

    form = FindingStatusForm()
    if form.validate_on_submit():
        try:
            set_finding_status(conn, finding_id, form.status.data, form.note.data)
            flash("Status saved.", "success")
            return redirect(url_for("dashboard.finding", finding_id=finding_id))
        except ServiceError as error:
            flash(str(error), "error")

    history = conn.execute(
        "SELECT * FROM finding_status_history WHERE finding_id = ? ORDER BY id DESC",
        (finding_id,),
    ).fetchall()
    return render_template(
        "finding.html",
        finding=row,
        current_status=current_finding_status(conn, finding_id),
        history=history,
        form=form,
    )


@dashboard_bp.route("/events")
def events():
    rows = _db().execute(
        """SELECT e.*, p.name AS project_name
           FROM guard_events e LEFT JOIN projects p ON p.id = e.project_id
           ORDER BY e.id DESC LIMIT 200"""
    ).fetchall()
    return render_template("events.html", events=rows)
