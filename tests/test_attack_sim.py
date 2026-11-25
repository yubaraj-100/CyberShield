import pytest

from demo.attack_sim import is_local_url


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8080",
    "http://localhost:8080/",
    "http://[::1]:8080",
])
def test_real_localhost_urls_are_allowed(url):
    assert is_local_url(url) is True


@pytest.mark.parametrize("url", [
    "http://127.0.0.1.evil.example",
    "http://localhost.evil.example",
    "http://evil.example/?next=http://127.0.0.1",
    "ftp://127.0.0.1",
    "127.0.0.1:8080",
])
def test_lookalike_or_nonlocal_urls_are_rejected(url):
    assert is_local_url(url) is False
