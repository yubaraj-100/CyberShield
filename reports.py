"""Rescan comparison and plain-text reports."""
from flask import Response


def compare_scans(conn, old_scan_id, new_scan_id):
    """Compare findings by fingerprint: new, fixed and still present."""
    old = {
        row["fingerprint"]: dict(row)
        for row in conn.execute("SELECT * FROM findings WHERE scan_id = ?", (old_scan_id,))
    }
    new = {
        row["fingerprint"]: dict(row)
        for row in conn.execute("SELECT * FROM findings WHERE scan_id = ?", (new_scan_id,))
    }
    return {
        "new": [new[key] for key in new if key not in old],
        "fixed": [old[key] for key in old if key not in new],
        "persisting": [new[key] for key in new if key in old],
    }


def scan_report_markdown(conn, scan_id):
    """A simple Markdown report with no secrets and no source snippets."""
    scan = conn.execute(
        """SELECT s.*, p.name AS project_name, p.root_path
           FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = ?""",
        (scan_id,),
    ).fetchone()
    if scan is None:
        return None
    findings = conn.execute(
        "SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)
    ).fetchall()
    tools = conn.execute(
        "SELECT * FROM scan_tool_results WHERE scan_id = ? ORDER BY id", (scan_id,)
    ).fetchall()
    lines = [
        f"# CyberShield scan report #{scan_id}",
        "",
        f"- Project: {scan['project_name']}",
        f"- Folder: {scan['root_path']}",
        f"- Status: {scan['status']}",
        f"- Started: {scan['started_at'] or '—'}",
        f"- Finished: {scan['finished_at'] or '—'}",
        f"- Files scanned: {scan['files_scanned']}",
        "",
        "## Scanner results",
        "",
    ]
    for tool in tools:
        lines.append(
            f"- {tool['tool_name']}: {tool['state']} "
            f"({tool['tool_version'] or 'version unknown'}) — {tool['message'] or 'no notes'}"
        )
    lines += ["", "## Findings", ""]
    if findings:
        for finding in findings:
            lines += [
                f"### {finding['title']} [{finding['severity']}]",
                "",
                f"- File: {finding['file_path'] or '—'}:{finding['line_number'] or '—'}",
                f"- Verification: {finding['verification']}",
                f"- Rule: {finding['rule_id'] or '—'}",
                f"- What this means: {finding['description'] or '—'}",
                f"- Evidence: {finding['evidence_redacted'] or 'none stored'}",
                f"- Suggested fix: {finding['recommendation'] or 'review manually'}",
                "",
            ]
    else:
        lines.append("No findings recorded.")
    lines.append(
        "\n> Findings are evidence that needs interpretation, not proof of a vulnerability."
    )
    return "\n".join(lines)


def markdown_response(text, filename):
    return Response(
        text,
        mimetype="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
