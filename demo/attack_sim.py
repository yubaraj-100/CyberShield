"""Localhost-only attack simulation against Guard.

It sends harmless-looking attack *patterns* so the demo can show what Guard
logs and blocks. It never targets a remote site.
"""
import argparse
import sys
import time
from urllib.parse import urlparse

import requests

TESTS = [
    ("normal request", "/"),
    ("XSS pattern", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"),
    ("SQL injection pattern", "/login?user=admin'+OR+1=1--"),
    ("path traversal pattern", "/static/%2e%2e%2fetc%2fpasswd"),
    ("sensitive file probe", "/.env"),
    ("scanner user-agent", "/"),
]

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def is_local_url(url):
    """Only allow real localhost hosts, not lookalike hostnames."""
    parsed = urlparse(url)
    return (
        parsed.scheme in ("http", "https")
        and parsed.hostname in LOCAL_HOSTS
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description="CyberShield localhost attack simulation")
    parser.add_argument("--url", default="http://127.0.0.1:8080",
                        help="Guard URL (must be localhost for this demo)")
    parser.add_argument("--burst", type=int, default=25,
                        help="number of rapid requests for the rate-limit test")
    args = parser.parse_args(argv)

    if not is_local_url(args.url):
        parser.error("This simulator is for localhost only.")

    session = requests.Session()
    print(f"Target: {args.url}\n")
    print("1. Detection examples")
    for name, path in TESTS:
        headers = {"User-Agent": "sqlmap/1.5"} if name == "scanner user-agent" else None
        try:
            response = session.get(args.url + path, headers=headers, timeout=10)
            print(f"  {name:24s} -> HTTP {response.status_code}")
        except requests.RequestException as error:
            print(f"  {name:24s} -> ERROR {error.__class__.__name__}")
        time.sleep(0.2)

    print(f"\n2. Rate-limit / Shield Breaker test ({args.burst} rapid requests)")
    codes = {}
    for _ in range(args.burst):
        try:
            response = session.get(args.url + "/", timeout=10)
            codes[response.status_code] = codes.get(response.status_code, 0) + 1
        except requests.RequestException:
            codes["error"] = codes.get("error", 0) + 1
    for code, count in sorted(codes.items(), key=lambda item: str(item[0])):
        print(f"  HTTP {code}: {count} request(s)")

    print("\nDone. Open the CyberShield dashboard (http://127.0.0.1:5000/guard) "
          "and the Events page to see what Guard recorded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
