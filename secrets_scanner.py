"""Safe detect-secrets wrapper: local only, no network, never stores raw secrets."""
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from file_discovery import ProjectTooLarge, discover_files
from scanner import MAX_FINDINGS, SKIP_DIRS, _fingerprint, _relative, _result

SECRETS_TIMEOUT_S = 120

# A high-entropy string is only a lead, so it stays 'suspected'. Known key
# formats get a higher severity because they are much less likely to be noise.
SEVERITY_BY_TYPE = {
    "Private Key": "critical",
    "AWS Access Key": "high",
    "Azure Storage Key": "high",
    "Cloudant Key": "high",
    "GitHub Token": "high",
    "GitLab Token": "high",
    "OpenAI Token": "high",
    "Stripe Token": "high",
    "Twilio Key": "high",
    "Slack Token": "high",
    "SendGrid Token": "high",
    "Discord Bot Token": "high",
    "Telegram Bot Token": "high",
    "NPM Token": "high",
    "PyPI Token": "high",
    "JWT Token": "high",
    "Artifactory Credentials": "high",
    "IbmCloudIamDetector": "high",
    "IbmCosHmacDetector": "high",
    "Softlayer Key": "high",
    "Basic Auth Credentials": "medium",
    "KeywordDetector": "medium",
    "High Entropy String": "medium",
    "Hex High Entropy String": "medium",
    "Base64 High Entropy String": "medium",
    "IPPublicDetector": "low",
}


def _package_version(package):
    try:
        return version(package)
    except PackageNotFoundError:
        return None


def _exclude_pattern():
    names = "|".join(re.escape(name) for name in SKIP_DIRS)
    return r"(^|[\\/])(" + names + r")([\\/]|$)"


def _normalize_item(item, root, rel_path):
    """Copy only safe fields: no line text, no raw secret, no source snippet."""
    secret_type = str(item.get("type") or "Possible secret")
    hashed = str(item.get("hashed_secret") or "")
    line = item.get("line_number")
    line = line if isinstance(line, int) and line > 0 else None
    severity = SEVERITY_BY_TYPE.get(secret_type, "medium")
    return {
        "fingerprint": _fingerprint("detect-secrets", rel_path, line)
        + hashlib_safe_suffix(hashed),
        "category": "secret",
        "title": f"Possible {secret_type}",
        "severity": severity,
        "verification": "suspected",
        "file_path": rel_path,
        "line_number": line,
        "rule_id": secret_type,
        "description": (
            f"detect-secrets flagged a possible {secret_type}. The raw value is "
            "never stored: only a one-way hash is kept for rescan comparison."
        ),
        "evidence_redacted": f"{secret_type}: [REDACTED]",
        "recommendation": (
            "Move the value to an environment variable or a secret manager, then "
            "rotate this credential because it may already be exposed."
        ),
    }


def hashlib_safe_suffix(hashed):
    """A short, non-reversible suffix keeps different secrets at one line distinct."""
    if not hashed:
        return ""
    return hashlib.sha256(hashed.encode("utf-8")).hexdigest()[:8]


def _chunks(items, size):
    for start in range(0, len(items), size):
        yield items[start:start + size]


def run_secrets(target_path, options=None):
    """Scan an explicit list of safe files for secrets, with no network access."""
    root = Path(target_path)
    try:
        files, stats = discover_files(root)
    except ProjectTooLarge as error:
        return _result("failed", f"Scan skipped for safety: {error}")
    if importlib.util.find_spec("detect_secrets") is None:
        return _result("skipped", "detect-secrets is not installed in this environment.")

    tool_version = _package_version("detect-secrets")
    if not files:
        return _result("skipped", "No files were found to scan.", tool_version)

    root_resolved = root.resolve()
    allowed_paths = {_relative(path, root_resolved) for path in files}
    base_command = [
        sys.executable, "-m", "detect_secrets",
        "-C", str(root_resolved),
        "scan",
        "--no-verify",  # NEVER phone home to verify a candidate secret
        "--disable-plugin", "IPPublicDetector",  # a public IP is not a secret
        "--exclude-files", _exclude_pattern(),
    ]

    merged = {}
    for batch in _chunks(files, 100):
        command = base_command + [str(path.resolve()) for path in batch]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=SECRETS_TIMEOUT_S,
                stdin=subprocess.DEVNULL,
                cwd=str(Path(__file__).resolve().parent),
            )
        except subprocess.TimeoutExpired:
            return _result("failed", f"detect-secrets timed out after {SECRETS_TIMEOUT_S} seconds.", tool_version)
        except OSError as error:
            return _result("failed", f"detect-secrets could not be started ({error.__class__.__name__}).", tool_version)

        if completed.returncode != 0:
            return _result("failed", "detect-secrets failed: " + completed.stderr.strip()[:500], tool_version)

        try:
            data = json.loads(completed.stdout)
        except json.JSONDecodeError:
            return _result("failed", "detect-secrets output could not be read as JSON.", tool_version)
        if not isinstance(data, dict) or not isinstance(data.get("results"), dict):
            return _result("failed", "detect-secrets output had an unexpected format.", tool_version)

        for rel_path, items in data["results"].items():
            if isinstance(items, list) and items:
                merged.setdefault(str(rel_path), []).extend(items)

    findings = []
    seen = set()
    for rel_path, items in merged.items():
        safe_rel = _relative(rel_path, root_resolved)
        # Defence in depth: skip excluded folders and anything not in the safe list.
        if any(part in SKIP_DIRS for part in Path(safe_rel).parts):
            continue
        if safe_rel not in allowed_paths:
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            finding = _normalize_item(item, root_resolved, safe_rel)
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
    if len(findings) >= MAX_FINDINGS:
        notes.append(f"Result list was cut at {MAX_FINDINGS} findings.")
    return _result(
        "succeeded",
        " ".join(notes) or None,
        tool_version,
        findings,
        stats["files"],
    )
