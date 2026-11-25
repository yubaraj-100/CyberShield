"""Scan orchestration: runs scanners, stores results, decides the final status."""
import logging
import sqlite3
import time

from db import get_db_connection
from scanner import run_bandit, run_pip_audit
from secrets_scanner import run_secrets

logger = logging.getLogger("cybershield")

# (name stored in the database, function). Tests can replace this list.
TOOLS = (
    ("bandit", run_bandit),
    ("detect-secrets", run_secrets),
    ("pip-audit", run_pip_audit),
)


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _final_status(states):
    """No successful tool = nothing was checked = failed, never 'clean'."""
    if "succeeded" not in states:
        return "failed"
    if "failed" in states:
        return "completed_with_errors"
    return "completed"


def _mark(conn, scan_id, status, files_scanned=0):
    with conn:
        conn.execute(
            "UPDATE scans SET status = ?, files_scanned = ?, finished_at = ? WHERE id = ?",
            (status, files_scanned, _now(), scan_id),
        )


def execute_scan(scan_id, project_id, target_path):
    """Run every tool, save the results, and set the final scan status."""
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                "UPDATE scans SET status = ?, started_at = ? WHERE id = ?",
                ("running", _now(), scan_id),
            )

        scan_row = conn.execute(
            "SELECT network_checks_allowed FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        options = {
            "network_checks_allowed": bool(
                scan_row["network_checks_allowed"] if scan_row else 0
            )
        }

        states = []
        files_scanned = 0
        seen_fingerprints = set()  # duplicate handling: one row per finding per scan
        for tool_name, tool_func in TOOLS:
            started = _now()
            try:
                result = tool_func(target_path, options)
            except Exception as error:  # a crashed scanner is a FAILED scanner
                logger.exception("Scanner %s crashed", tool_name)
                result = {"state": "failed", "message": f"Unexpected error: {error.__class__.__name__}"}
            finished = _now()

            state = result.get("state")
            if state not in ("succeeded", "skipped", "failed"):
                state = "failed"
            states.append(state)
            # Tools report the same project from different angles; do not sum
            # their counts or a single-file project appears scanned twice.
            files_scanned = max(
                files_scanned, int(result.get("files_scanned") or 0)
            )

            # One transaction per tool: the tool row and its findings are saved together or not at all.
            with conn:
                cursor = conn.execute(
                    """INSERT INTO scan_tool_results
                       (scan_id, tool_name, tool_version, state, message, started_at, finished_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (scan_id, tool_name, result.get("version"), state,
                     result.get("message"), started, finished),
                )
                tool_result_id = cursor.lastrowid
                for f in result.get("findings", []):
                    fingerprint = f["fingerprint"]
                    if fingerprint in seen_fingerprints:
                        continue
                    seen_fingerprints.add(fingerprint)
                    conn.execute(
                        """INSERT INTO findings
                           (scan_id, tool_result_id, fingerprint, category, title, severity,
                            verification, file_path, line_number, rule_id, description,
                            evidence_redacted, impact, recommendation)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (scan_id, tool_result_id, fingerprint, f["category"], f["title"],
                         f["severity"], f["verification"], f.get("file_path"), f.get("line_number"),
                         f.get("rule_id"), f.get("description"), f.get("evidence_redacted"),
                         f.get("impact"), f.get("recommendation")),
                    )

        _mark(conn, scan_id, _final_status(states), files_scanned)
    except Exception:
        logger.exception("Scan %s failed", scan_id)
        try:
            _mark(conn, scan_id, "failed")
        except sqlite3.Error:
            logger.exception("Could not mark scan %s as failed", scan_id)
        raise
    finally:
        conn.close()