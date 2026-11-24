from guard_rules import client_ip, inspect_request


class FakeRequest:
    def __init__(self, remote="127.0.0.1", headers=None):
        self.remote = remote
        self.headers = headers or {}


def _ids(method, path, query="", headers=None):
    return [m["rule_id"] for m in inspect_request(method, path, query, headers or {})]


def test_normal_request_is_not_flagged():
    assert _ids("GET", "/", "page=2", {"User-Agent": "Mozilla/5.0"}) == []


def test_sql_injection_is_flagged():
    rules = _ids("GET", "/login", "user=admin'+OR+1=1--")
    assert "sqli_or_tautology" in rules
    rules = _ids("GET", "/products", "q=1%20UNION%20SELECT%20password")
    assert "sqli_union" in rules


def test_xss_and_traversal_are_flagged():
    assert "xss_script" in _ids("GET", "/search", "q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert "path_traversal" in _ids("GET", "/static/%2e%2e%2fetc%2fpasswd")


def test_scanner_user_agent_and_sensitive_file_are_flagged():
    rules = _ids("GET", "/", "", {"User-Agent": "sqlmap/1.5"})
    assert "scanner_user_agent" in rules
    assert "sensitive_file" in _ids("GET", "/.env")


def test_forwarded_header_is_ignored_unless_proxy_is_trusted():
    request = FakeRequest("203.0.113.5", {"X-Forwarded-For": "198.51.100.9"})
    assert client_ip(request) == "203.0.113.5"
    assert client_ip(request, ["203.0.113.5"]) == "198.51.100.9"
