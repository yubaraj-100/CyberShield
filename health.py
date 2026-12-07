"""Read-only health checks for the local CyberShield dashboard.

The checks never change the database or send anything off the machine. Browser
requests to ``/health`` get a small HTML status page; scripts and tests get JSON.
"""
import os
import platform
import shutil
import time
from datetime import datetime, timezone

from flask import current_app

import db
from db import get_db_connection

PROCESS_STARTED = time.monotonic()


def _utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_duration(seconds):
    seconds = max(0, int(seconds))
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _format_bytes(size):
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            if unit == "B":
                return f"{value:.0f} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def _check(name, state, detail):
    return {"name": name, "status": state, "detail": detail}


def _database_check(checks):
    database = {
        "ok": False,
        "mode": "—",
        "size": "—",
        "tables": 0,
        "findings": 0,
        "events": 0,
        "events_24h": 0,
        "suspicious_24h": 0,
        "last_event": "—",
    }
    conn = None
    try:
        conn = get_db_connection()
        quick = conn.execute("PRAGMA quick_check").fetchone()[0]
        if str(quick).lower() != "ok":
            raise RuntimeError(f"quick_check returned {quick}")
        database["mode"] = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).upper()
        database["tables"] = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
        database["findings"] = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        database["events"] = conn.execute("SELECT COUNT(*) FROM guard_events").fetchone()[0]
        database["events_24h"] = conn.execute(
            "SELECT COUNT(*) FROM guard_events "
            "WHERE occurred_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-24 hours')"
        ).fetchone()[0]
        database["suspicious_24h"] = conn.execute(
            "SELECT COUNT(*) FROM guard_events "
            "WHERE event_type = 'suspicious_request' "
            "AND occurred_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-24 hours')"
        ).fetchone()[0]
        database["last_event"] = (
            conn.execute("SELECT MAX(occurred_at) FROM guard_events").fetchone()[0] or "—"
        )
        if db.DB_PATH.exists():
            database["size"] = _format_bytes(db.DB_PATH.stat().st_size)
        database["ok"] = True
        checks.append(_check(
            "Database",
            "pass",
            f"SQLite {database['mode']}, quick check ok, {database['tables']} tables, "
            f"{database['size']}",
        ))
    except Exception as error:  # a broken database must not break the page
        checks.append(_check(
            "Database",
            "fail",
            f"Database check failed: {type(error).__name__}: {error}",
        ))
    finally:
        if conn is not None:
            conn.close()
    return database


def _disk_check(checks):
    try:
        usage = shutil.disk_usage(db.DB_PATH.parent)
        percent_free = (usage.free / usage.total * 100) if usage.total else 0
        state = "pass" if percent_free >= 10 else "warn"
        checks.append(_check(
            "Disk space",
            state,
            f"{_format_bytes(usage.free)} free of {_format_bytes(usage.total)} "
            f"({percent_free:.0f}%)",
        ))
        return {
            "free": _format_bytes(usage.free),
            "total": _format_bytes(usage.total),
            "percent_free": f"{percent_free:.0f}%",
        }
    except OSError as error:
        checks.append(_check("Disk space", "warn", f"Could not read disk space: {error}"))
        return {"free": "—", "total": "—", "percent_free": "—"}


def _security_checks(checks):
    auth_on = bool(current_app.config.get("AUTH_REQUIRED", True))
    csrf_on = bool(current_app.config.get("WTF_CSRF_ENABLED", False))
    guard_logging = bool(current_app.config.get("GUARD_LOGGING_ENABLED", True))
    debug_on = bool(current_app.debug)

    checks.append(_check(
        "Login gate",
        "pass" if auth_on else "warn",
        "Enabled: dashboard and API need a signed-in account"
        if auth_on else "Disabled: local API escape hatch is active",
    ))
    checks.append(_check(
        "CSRF protection",
        "pass" if csrf_on else "warn",
        "Enabled on dashboard forms" if csrf_on else "Disabled: forms are not protected",
    ))
    checks.append(_check(
        "Guard request logging",
        "pass" if guard_logging else "warn",
        "Enabled: API requests are recorded locally"
        if guard_logging else "Disabled: API requests are not recorded",
    ))
    checks.append(_check(
        "Debug mode",
        "pass" if not debug_on else "warn",
        "Off" if not debug_on else "On: do not use this for a demo or deployment",
    ))

    return {
        "auth_required": auth_on,
        "csrf": csrf_on,
        "guard_logging": guard_logging,
        "debug": debug_on,
    }


def collect_health():
    """Return a JSON-safe health report built from read-only local checks."""
    checks = []
    database = _database_check(checks)
    storage = _disk_check(checks)
    security = _security_checks(checks)

    if any(item["status"] == "fail" for item in checks):
        status = "fault"
    elif any(item["status"] == "warn" for item in checks):
        status = "degraded"
    else:
        status = "healthy"

    uptime_seconds = int(time.monotonic() - PROCESS_STARTED)
    return {
        "status": status,
        "generated_at": _utc_now(),
        "uptime_seconds": uptime_seconds,
        "uptime": _format_duration(uptime_seconds),
        "checks": checks,
        "database": database,
        "storage": storage,
        "security": security,
        "system": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "pid": os.getpid(),
        },
    }
