"""Pattern-based request checks for Guard.

These rules are leads, not proof: they can be bypassed and can produce false
positives. By default Guard only logs them (detect-only mode).
"""
import ipaddress
import re
from urllib.parse import unquote

MAX_QUERY_LENGTH = 2048
MAX_BODY_SAMPLE = 4096
MAX_RULES_RETURNED = 5

# (rule_id, compiled pattern, title, severity, plain-English detail)
PATTERNS = (
    ("path_traversal", re.compile(r"(\.\./|\.\.\\|%2e%2e[/\\]|%2e%2e%2f)", re.I),
     "Path traversal attempt", "high",
     "The request tries to read a file outside the application folder."),
    ("sqli_union", re.compile(r"\bunion\s+(all\s+)?select\b", re.I),
     "SQL UNION attempt", "high",
     "The request looks like it is trying to read data from a database."),
    ("sqli_or_tautology", re.compile(r"(['\"])\s*or\s*\d+\s*=\s*\d+", re.I),
     "SQL tautology attempt", "high",
     "The request looks like it is trying to bypass a login check."),
    ("xss_script", re.compile(r"<\s*script\b|javascript:|onerror\s*=|<img[^>]+src", re.I),
     "Cross-site scripting attempt", "high",
     "The request tries to make the victim's browser run attacker code."),
    ("sensitive_file", re.compile(r"(\.env\b|wp-config\.php|/etc/passwd|\.git/config|id_rsa)", re.I),
     "Sensitive file probe", "medium",
     "The request tries to fetch a configuration file that may contain secrets."),
    ("command_injection", re.compile(r"(;\s*(cat|whoami|id|ls|curl)\b|\|\s*(sh|bash)\b|`[^`]+`)", re.I),
     "Command injection attempt", "high",
     "The request tries to run an operating-system command on the server."),
)

SCANNER_AGENTS = re.compile(
    r"sqlmap|nikto|nmap|acunetix|nessus|masscan|dirbuster|wpscan", re.I
)


def _valid_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def client_ip(request, trusted_proxies=()):
    """Only trust X-Forwarded-For when the immediate peer is a trusted proxy."""
    peer = request.remote or "127.0.0.1"
    trusted = {str(p) for p in (trusted_proxies or ())}
    if peer in trusted:
        forwarded = request.headers.get("X-Forwarded-For", "")
        first = forwarded.split(",")[0].strip() if forwarded else ""
        if _valid_ip(first):
            return first
    return peer


def inspect_request(method, path, query_string, headers, body_sample=b""):
    """Return a short list of suspicious-rule dictionaries for one request."""
    try:
        body_text = body_sample.decode("utf-8", errors="ignore")[:MAX_BODY_SAMPLE]
    except (AttributeError, TypeError):
        body_text = str(body_sample or "")[:MAX_BODY_SAMPLE]

    raw = " ".join([
        str(method or ""),
        str(path or ""),
        str(query_string or ""),
        str(headers.get("User-Agent", "")),
        str(headers.get("Referer", "")),
        body_text,
    ])
    # Two decode passes catch simple %25-encoded attempts without executing code.
    decoded = unquote(unquote(raw)).replace("+", " ")
    haystack = f"{raw} {decoded}"

    matches = []
    for rule_id, pattern, title, severity, detail in PATTERNS:
        if pattern.search(haystack):
            matches.append({
                "rule_id": rule_id,
                "title": title,
                "severity": severity,
                "detail": detail,
            })

    if len(str(query_string or "")) > MAX_QUERY_LENGTH:
        matches.append({
            "rule_id": "oversized_query",
            "title": "Unusually long query string",
            "severity": "low",
            "detail": "The request carries far more data in the URL than a normal visitor.",
        })
    if SCANNER_AGENTS.search(str(headers.get("User-Agent", ""))):
        matches.append({
            "rule_id": "scanner_user_agent",
            "title": "Automated scanner user-agent",
            "severity": "medium",
            "detail": "The request identifies itself as an automated security scanner.",
        })

    return matches[:MAX_RULES_RETURNED]
