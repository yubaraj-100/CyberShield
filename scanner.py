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

from file_discovery import SKIP_DIRS, ProjectTooLarge, check_limits, discover_files

BASE_DIR = Path(__file__).resolve().parent
BANDIT_TIMEOUT_S = 120
MAX_FINDINGS = 5000  # protects the database from a huge or hostile result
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
    """Return a safe project-relative path for scanner output.

    Some tools report paths relative to the scanned root, so resolve those
    against *root* instead of the process working directory.
    """
    try:
        root_path = Path(root).resolve()
        path = Path(filename)
        if not path.is_absolute():
            path = root_path / path
        return str(path.resolve().relative_to(root_path)).replace("\\", "/")
    except (TypeError, ValueError, OSError):
        return str(filename)


def _chunks(items, size):
    for start in range(0, len(items), size):
        yield items[start:start + size]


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


def run_bandit(target_path, options=None):
    """Run Bandit read-only over an explicit list of safe files."""
    root = Path(target_path)
    try:
        files, _ = discover_files(root)
    except ProjectTooLarge as error:
        return _result("failed", f"Scan skipped for safety: {error}")
    if importlib.util.find_spec("bandit") is None:
        return _result("skipped", "Bandit is not installed in this environment.")

    root = root.resolve()
    python_files = [path for path in files if path.suffix.lower() == ".py"]
    if not python_files:
        return _result("skipped", "No Python files were found to scan.", _package_version("bandit"))

    bandit_version = _package_version("bandit")
    allowed_paths = {_relative(path, root) for path in python_files}
    files_scanned = 0
    findings = []
    seen = set()
    parse_errors = 0

    for batch in _chunks(python_files, 100):
        command = [
            sys.executable, "-m", "bandit", "-f", "json", "-q",
            *(str(path) for path in batch),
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
        files_scanned += (
            len([key for key in metrics if key != "_totals"]) if isinstance(metrics, dict) else 0
        )
        errors = data.get("errors")
        parse_errors += len(errors) if isinstance(errors, list) else 0

        for item in data["results"]:
            if not isinstance(item, dict):
                continue
            finding = _normalize_bandit_item(item, root)
            # Defence in depth: never report a path outside the safe file list.
            if finding["file_path"] not in allowed_paths:
                continue
            fingerprint = finding["fingerprint"]
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            findings.append(finding)
            if len(findings) >= MAX_FINDINGS:
                break
        if len(findings) >= MAX_FINDINGS:
            break

    notes = []
    if parse_errors:
        notes.append(f"{parse_errors} file(s) could not be parsed by Bandit.")
    if len(findings) >= MAX_FINDINGS:
        notes.append(f"Result list was cut at {MAX_FINDINGS} findings.")
    return _result("succeeded", " ".join(notes) or None, bandit_version, findings, files_scanned)


PIP_AUDIT_TIMEOUT_S = 120


def _normalize_pip_audit_vuln(dependency, vuln):
    """Build a finding without storing any source code or secret material."""
    name = str(dependency.get("name") or "unknown package")
    version = str(dependency.get("version") or "unknown")
    advisory = str(vuln.get("id") or "UNKNOWN")
    rel_path = "requirements.txt"
    description = str(vuln.get("description") or "Known vulnerability in this dependency.")
    fixes = vuln.get("fix_versions") or []
    fix_text = f" Upgrade to {fixes[0]}." if fixes else ""
    return {
        "fingerprint": _fingerprint(f"pip-audit:{advisory}", f"{name}=={version}", None),
        "category": "dependency",
        "title": f"Vulnerable dependency: {name} {version}",
        "severity": "medium",  # pip-audit does not provide a severity score
        "verification": "suspected",
        "file_path": rel_path,
        "line_number": None,
        "rule_id": advisory,
        "description": description[:1000] + fix_text,
        "evidence_redacted": f"{name}=={version} / {advisory}",
        "recommendation": (
            f"Review advisory {advisory} and upgrade {name} to a fixed version."
        ),
    }


def run_pip_audit(target_path, options=None):
    """Opt-in dependency scan. Verified safe options: never installs or resolves."""
    if not options or not options.get("network_checks_allowed"):
        return _result(
            "skipped",
            "Dependency scanning is opt-in and needs internet access. "
            "Enable it only for projects you trust.",
            _package_version("pip-audit"),
        )
    if importlib.util.find_spec("pip_audit") is None:
        return _result("skipped", "pip-audit is not installed in this environment.")

    root = Path(target_path)
    try:
        check_limits(root)
    except ProjectTooLarge as error:
        return _result("failed", f"Scan skipped for safety: {error}")
    requirements = root / "requirements.txt"
    if not requirements.is_file():
        return _result(
            "skipped",
            "No requirements.txt found in the project root.",
            _package_version("pip-audit"),
        )

    tool_version = _package_version("pip-audit")
    command = [
        sys.executable, "-m", "pip_audit",
        "-r", str(requirements),
        "--disable-pip",  # VERIFIED: do not use pip to install anything
        "--no-deps",      # VERIFIED: no dependency resolution
        "-f", "json",
        "--progress-spinner", "off",
        "--timeout", "10",
    ]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=PIP_AUDIT_TIMEOUT_S,
            stdin=subprocess.DEVNULL,
            cwd=str(BASE_DIR),
        )
    except subprocess.TimeoutExpired:
        return _result("failed", f"pip-audit timed out after {PIP_AUDIT_TIMEOUT_S} seconds.", tool_version)
    except OSError as error:
        return _result("failed", f"pip-audit could not be started ({error.__class__.__name__}).", tool_version)

    # pip-audit exits 0 when clean and 1 when it reports vulnerabilities.
    if completed.returncode not in (0, 1):
        return _result("failed", "pip-audit failed: " + completed.stderr.strip()[:500], tool_version)

    try:
        data = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return _result("failed", "pip-audit output could not be read as JSON.", tool_version)
    if not isinstance(data, dict) or not isinstance(data.get("dependencies"), list):
        return _result("failed", "pip-audit output had an unexpected format.", tool_version)

    findings = []
    for dependency in data["dependencies"]:
        if not isinstance(dependency, dict):
            continue
        vulns = dependency.get("vulns") or []
        if not isinstance(vulns, list):
            continue
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            findings.append(_normalize_pip_audit_vuln(dependency, vuln))
            if len(findings) >= MAX_FINDINGS:
                break
        if len(findings) >= MAX_FINDINGS:
            break

    notes = []
    if len(findings) >= MAX_FINDINGS:
        notes.append(f"Result list was cut at {MAX_FINDINGS} findings.")
    return _result("succeeded", " ".join(notes) or None, tool_version, findings, 1)