"""Safe wrappers around external security scanners.

Rules: read-only, no shell, argument lists only, timeouts, and a scanner
failure is always reported as a failure (never as a clean result).
"""
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
BANDIT_TIMEOUT_S = 120
MAX_FINDINGS = 5000  # protects the database from a huge or hostile result
SKIP_DIRS = (
    ".git", ".venv", "venv", "env", "node_modules", "dist", "build",
    "__pycache__", ".tox", ".mypy_cache", ".pytest_cache",
)
SEVERITY_MAP = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high"}


def check_tool_availability(tool_name):
    """Check if a security tool executable is available in the environment."""
    return shutil.which(tool_name) is not None


def _package_version(package):
    try:
        return version(package)
    except PackageNotFoundError:
        return None


def _result(state, message=None, tool_version=None, findings=None, files_scanned=0):
    """The one standard shape every scanner wrapper returns."""
    return {
        "state": state,  # succeeded | skipped | failed
        "message": message,
        "version": tool_version,
        "findings": findings or [],
        "files_scanned": files_scanned,
    }


def _relative(filename, root):
    try:
        return str(Path(filename).resolve().relative_to(root)).replace("\\", "/")
    except (ValueError, OSError):
        return str(filename)


def _fingerprint(rule_id, rel_path, line):
    """Stable ID for matching the same finding across rescans (never hashes source code)."""
    raw = f"{rule_id}|{rel_path}|{line}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _normalize_bandit_item(item, root):
    """Convert one Bandit result into CyberShield's common finding format.

    The 'code' snippet is deliberately NOT copied: it may contain a secret.
    """
    rule_id = str(item.get("test_id") or "UNKNOWN")
    rel_path = _relative(item.get("filename", ""), root)
    line = item.get("line_number")
    line = line if isinstance(line, int) and line > 0 else None
    severity = SEVERITY_MAP.get(str(item.get("issue_severity", "")).upper(), "medium")
    confidence = str(item.get("issue_confidence", "undefined")).lower()
    title = str(item.get("test_name") or rule_id).replace("_", " ")
    more_info = item.get("more_info")
    return {
        "fingerprint": _fingerprint(rule_id, rel_path, line),
        "category": "code",
        "title": title,
        "severity": severity,
        "verification": "suspected",  # static analysis: a lead, not proof
        "file_path": rel_path,
        "line_number": line,
        "rule_id": rule_id,
        "description": f"{item.get('issue_text', '')} (Bandit confidence: {confidence}.)",
        "recommendation": f"See Bandit documentation: {more_info}" if more_info else None,
    }


def run_bandit(target_path):
    """Run Bandit read-only against a folder and return normalized findings."""
    root = Path(target_path)
    if not root.is_dir():
        return _result("failed", "Project folder does not exist or is not a folder.")
    if importlib.util.find_spec("bandit") is None:
        return _result("skipped", "Bandit is not installed in this environment.")

    root = root.resolve()
    bandit_version = _package_version("bandit")
    excludes = ",".join(str(root / name) for name in SKIP_DIRS)
    command = [
        sys.executable, "-m", "bandit",
        "-r", str(root), "-f", "json", "-q", "-x", excludes,
    ]  # an argument list, never a shell string

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=BANDIT_TIMEOUT_S,
            stdin=subprocess.DEVNULL,
            cwd=str(BASE_DIR),
        )
    except subprocess.TimeoutExpired:
        return _result("failed", f"Bandit timed out after {BANDIT_TIMEOUT_S} seconds.", bandit_version)
    except OSError as error:
        return _result("failed", f"Bandit could not be started ({error.__class__.__name__}).", bandit_version)

    # Bandit exits 0 when clean and 1 when it found issues; anything else is an error.
    if completed.returncode not in (0, 1):
        return _result("failed", "Bandit failed: " + completed.stderr.strip()[:500], bandit_version)

    try:
        data = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return _result("failed", "Bandit output could not be read as JSON.", bandit_version)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return _result("failed", "Bandit output had an unexpected format.", bandit_version)

    metrics = data.get("metrics")
    files_scanned = (
        len([key for key in metrics if key != "_totals"]) if isinstance(metrics, dict) else 0
    )
    if files_scanned == 0 and not data["results"]:
        return _result("skipped", "No Python files were found to scan.", bandit_version)

    findings = []
    for item in data["results"]:
        if not isinstance(item, dict):
            continue
        finding = _normalize_bandit_item(item, root)
        if any(part in SKIP_DIRS for part in Path(finding["file_path"]).parts):
            continue  # second line of defence for excluded folders
        findings.append(finding)
        if len(findings) >= MAX_FINDINGS:
            break

    notes = []
    errors = data.get("errors")
    if isinstance(errors, list) and errors:
        notes.append(f"{len(errors)} file(s) could not be parsed by Bandit.")
    if len(findings) >= MAX_FINDINGS:
        notes.append(f"Result list was cut at {MAX_FINDINGS} findings.")
    return _result("succeeded", " ".join(notes) or None, bandit_version, findings, files_scanned)


def run_pip_audit(target_path):
    """Dependency scanning is OFF until pip-audit's safe options are verified."""
    return _result(
        "skipped",
        "Dependency scanning is not enabled yet (safe pip-audit options still to be verified).",
        _package_version("pip-audit"),
    )