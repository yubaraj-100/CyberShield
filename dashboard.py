"""Offline browser dashboard for CyberShield (Jinja templates + CSRF forms)."""
import sqlite3

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from breaker import ShieldBreaker
from db import get_db_connection
from forms import (
    BreakerActionForm,
    BreakerSettingsForm,
    FindingStatusForm,
    ProjectForm,
    ScanForm,
)
from reports import compare_scans, markdown_response, scan_report_markdown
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


@dashboard_bp.route("/scans/<int:scan_id>/report.md")
def scan_report(scan_id):
    text = scan_report_markdown(_db(), scan_id)
    if text is None:
        abort(404)
    return markdown_response(text, f"cybershield-scan-{scan_id}.md")


@dashboard_bp.route("/projects/<int:project_id>/compare")
def compare(project_id):
    conn = _db()
    project = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if project is None:
        abort(404)
    scans = conn.execute(
        "SELECT id, status, created_at FROM scans WHERE project_id = ? ORDER BY id DESC",
        (project_id,),
    ).fetchall()
    old_id = request.args.get("old", type=int)
    new_id = request.args.get("new", type=int)
    if old_id is None and new_id is None and len(scans) >= 2:
        old_id, new_id = scans[1]["id"], scans[0]["id"]
    allowed = {row["id"] for row in scans}
    if old_id is not None or new_id is not None:
        if old_id not in allowed or new_id not in allowed or old_id == new_id:
            abort(404)
    result = None
    if old_id and new_id and old_id != new_id:
        result = {
            **compare_scans(conn, old_id, new_id),
            "old_id": old_id,
            "new_id": new_id,
        }
    return render_template("compare.html", project=project, scans=scans, result=result)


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


@dashboard_bp.route("/guard")
def guard_index():
    rows = _db().execute("SELECT id, name FROM projects ORDER BY id DESC").fetchall()
    if rows:
        return redirect(url_for("dashboard.guard_controls", project_id=rows[0]["id"]))
    return render_template("guard.html", project=None, projects=rows)


@dashboard_bp.route("/guard/<int:project_id>", methods=["GET", "POST"])
def guard_controls(project_id):
    conn = _db()
    project = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if project is None:
        abort(404)

    breaker = ShieldBreaker(project_id)
    settings_form = BreakerSettingsForm()
    action_form = BreakerActionForm()

    if request.method == "POST":
        if action_form.trip.data or action_form.reset.data:
            if action_form.validate_on_submit():
                if action_form.trip.data:
                    cooldown = breaker.trip("Manual trip from dashboard", manual=True)
                    flash(f"Shield Breaker tripped. Site closed for {cooldown} seconds.", "info")
                else:
                    breaker.reset("Manual reset from dashboard")
                    flash("Shield Breaker reset. The site is accepting requests again.", "success")
                return redirect(url_for("dashboard.guard_controls", project_id=project_id))
        elif settings_form.submit.data and settings_form.validate_on_submit():
            try:
                breaker.update_settings(
                    enabled=settings_form.enabled.data,
                    mode=settings_form.mode.data,
                    allowlist=[
                        line.strip() for line in (settings_form.allowlist.data or "").splitlines()
                        if line.strip()
                    ],
                    ip_limit_requests=settings_form.ip_limit_requests.data,
                    ip_limit_window_s=settings_form.ip_limit_window_s.data,
                    ip_block_s=settings_form.ip_block_s.data,
                    site_max_rps=settings_form.site_max_rps.data,
                    site_max_connections=settings_form.site_max_connections.data,
                    site_max_latency_ms=settings_form.site_max_latency_ms.data,
                    sustain_s=settings_form.sustain_s.data,
                    cooldown_initial_s=settings_form.cooldown_initial_s.data,
                    cooldown_max_s=settings_form.cooldown_max_s.data,
                )
            except (ValueError, sqlite3.IntegrityError) as error:
                flash(f"Guard settings were not saved: {error}", "error")
            else:
                flash("Guard settings saved.", "success")
                return redirect(url_for("dashboard.guard_controls", project_id=project_id))

    state = breaker.settings()
    settings_form.enabled.data = bool(state["enabled"])
    settings_form.mode.data = state["mode"]
    for field_name in (
        "ip_limit_requests", "ip_limit_window_s", "ip_block_s",
        "site_max_rps", "site_max_connections", "site_max_latency_ms",
        "sustain_s", "cooldown_initial_s", "cooldown_max_s",
    ):
        getattr(settings_form, field_name).data = state[field_name]
    settings_form.allowlist.data = "\n".join(breaker.allowlist())

    blocked = conn.execute(
        "SELECT * FROM blocked_ips WHERE project_id = ? ORDER BY id DESC LIMIT 50",
        (project_id,),
    ).fetchall()
    transitions = conn.execute(
        "SELECT * FROM breaker_events WHERE project_id = ? ORDER BY id DESC LIMIT 30",
        (project_id,),
    ).fetchall()
    suspicious = conn.execute(
        """SELECT * FROM guard_events
           WHERE project_id = ? AND event_type = 'suspicious_request'
           ORDER BY id DESC LIMIT 50""",
        (project_id,),
    ).fetchall()
    return render_template(
        "guard.html",
        project=project,
        projects=None,
        settings_form=settings_form,
        action_form=action_form,
        state=state,
        blocked=blocked,
        transitions=transitions,
        suspicious=suspicious,
    )
