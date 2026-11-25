"""Guard: a small aiohttp reverse proxy with rate limiting and Shield Breaker.

Guard never stops the client's application or database. When the breaker is
open it simply refuses new requests with a clear 503 page; requests already in
progress are allowed to finish and are never queued.
"""
import argparse
import asyncio
import logging
import time

from aiohttp import ClientSession, ClientTimeout, TCPConnector, web

from breaker import ShieldBreaker
from db import get_db_connection, init_db
from guard_rules import client_ip, inspect_request

logger = logging.getLogger("cybershield")

BREAKER_KEY = web.AppKey("breaker", ShieldBreaker)
BACKEND_URL_KEY = web.AppKey("backend_url", str)
TRUSTED_PROXIES_KEY = web.AppKey("trusted_proxies", tuple)
SESSION_KEY = web.AppKey("session", ClientSession)

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length",
}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; object-src 'none'; "
        "frame-ancestors 'none'; base-uri 'self'"
    ),
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


def _apply_security_headers(headers):
    """Guard's policy wins; remove any weaker backend copy first."""
    for key, value in SECURITY_HEADERS.items():
        for existing in [name for name in headers if name.lower() == key.lower()]:
            del headers[existing]
        headers[key] = value
    return headers


BLOCK_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>{title}</title><style>
body{{font-family:Segoe UI,Arial,sans-serif;background:#0d1420;color:#e8eef7;
margin:0;padding:3rem;line-height:1.6}}main{{max-width:640px;margin:auto;
background:#162131;border:1px solid #2b3b52;border-radius:10px;padding:2rem}}
h1{{color:#4fd1c5;margin-top:0}}.muted{{color:#9fb0c6}}
</style></head><body><main><h1>{title}</h1><p>{message}</p>
<p class="muted">Guard is protecting this site. Your request was not queued — please try again shortly.</p>
</main></body></html>"""


def _log_event(project_id, ip, event_type, action, method, path, rule_id, detail):
    try:
        conn = get_db_connection()
        with conn:
            conn.execute(
                """INSERT INTO guard_events
                   (project_id, event_type, action, source_ip, method, path, rule_id, detail)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (project_id, event_type, action, ip, method, path, rule_id, detail),
            )
    except Exception:
        logger.exception("Could not write Guard event")
    finally:
        try:
            conn.close()
        except UnboundLocalError:
            pass


def _page(status, title, message, retry_after=None):
    headers = dict(SECURITY_HEADERS)
    if retry_after is not None:
        headers["Retry-After"] = str(max(1, int(retry_after)))
    body = BLOCK_PAGE.format(title=title, message=message).encode("utf-8")
    return web.Response(status=status, body=body, content_type="text/html", headers=headers)


async def _startup(app):
    app[SESSION_KEY] = ClientSession(
        timeout=ClientTimeout(total=15, connect=3),
        connector=TCPConnector(limit=200),
    )


async def _cleanup(app):
    session = app.get(SESSION_KEY)
    if session is not None:
        await session.close()


async def handle_request(request):
    app = request.app
    breaker = app[BREAKER_KEY]
    ip = client_ip(request, app[TRUSTED_PROXIES_KEY])
    path = request.path  # decoded, for rule inspection and readable logs
    raw_path = request.raw_path  # encoded path + query, including original escaping
    method = request.method
    query = request.query_string

    body = await request.read()
    rules = inspect_request(method, path, query, request.headers, body)
    for rule in rules:
        _log_event(
            breaker.project_id, ip, "suspicious_request", "logged",
            method, path, rule["rule_id"], rule["detail"],
        )

    decision = breaker.evaluate(ip, rules, method, path)
    if decision["decision"] == "site_open":
        return _page(
            503, "Temporarily offline",
            "The Shield Breaker has closed this site to protect the application and its data.",
            decision.get("retry_after"),
        )
    if decision["decision"] == "rate_limited":
        return _page(
            429, "Too many requests",
            "This visitor is sending requests too quickly and is temporarily blocked.",
            decision.get("retry_after"),
        )

    breaker.note_connection_start()
    started = time.monotonic()
    try:
        url = app[BACKEND_URL_KEY] + raw_path
        headers = {
            key: value for key, value in request.headers.items()
            if key.lower() not in HOP_BY_HOP
        }
        headers["X-Forwarded-For"] = ip
        async with app[SESSION_KEY].request(
            method, url, headers=headers, data=body or None, allow_redirects=False
        ) as response:
            payload = await response.read()
            latency_ms = (time.monotonic() - started) * 1000
            ok = response.status < 500
            breaker.note_backend(latency_ms, ok)
            response_headers = {
                key: value for key, value in response.headers.items()
                if key.lower() not in HOP_BY_HOP
            }
            response_headers = _apply_security_headers(response_headers)
            return web.Response(
                status=response.status,
                body=payload,
                headers=response_headers,
            )
    except Exception:
        logger.exception("Backend request failed")
        breaker.note_backend_error()
        return _page(502, "Backend unavailable", "The protected application did not answer.")
    finally:
        breaker.note_connection_end()


def create_guard_app(backend_url, project_id, trusted_proxies=(), mode=None, clock=None):
    """Build the Guard aiohttp application. Useful for tests and the CLI."""
    breaker = ShieldBreaker(project_id, trusted_proxies=trusted_proxies, clock=clock)
    if mode is not None:
        breaker.set_mode(mode)
    app = web.Application(client_max_size=2 * 1024 * 1024)
    app[BREAKER_KEY] = breaker
    app[BACKEND_URL_KEY] = backend_url.rstrip("/")
    app[TRUSTED_PROXIES_KEY] = tuple(trusted_proxies or ())
    app.router.add_route("*", "/{tail:.*}", handle_request)
    app.on_startup.append(_startup)
    app.on_cleanup.append(_cleanup)
    return app


def main(argv=None):
    parser = argparse.ArgumentParser(description="CyberShield Guard reverse proxy")
    parser.add_argument("--project-id", type=int, required=True,
                        help="ID of the project Guard protects")
    parser.add_argument("--backend", default="http://127.0.0.1:5001",
                        help="URL of the protected application")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--trusted-proxy", action="append", default=[],
                        help="IP allowed to supply X-Forwarded-For (repeatable)")
    parser.add_argument("--mode", choices=("detect", "block"), default=None,
                        help="Override the saved detection/block mode for this run")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO)
    init_db()
    conn = get_db_connection()
    try:
        exists = conn.execute(
            "SELECT 1 FROM projects WHERE id = ?", (args.project_id,)
        ).fetchone()
    finally:
        conn.close()
    if exists is None:
        parser.error(f"No project with ID {args.project_id} in the CyberShield database.")

    app = create_guard_app(
        args.backend, args.project_id,
        trusted_proxies=args.trusted_proxy, mode=args.mode,
    )
    print(f"Guard listening on http://{args.host}:{args.port} -> {args.backend}")
    web.run_app(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
