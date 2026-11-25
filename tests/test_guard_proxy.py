import asyncio

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from db import get_db_connection
from guard_proxy import BREAKER_KEY, SECURITY_HEADERS, create_guard_app


@pytest.fixture
def project_id(tmp_path):
    conn = get_db_connection()
    try:
        cur = conn.execute(
            "INSERT INTO projects (name, root_path) VALUES (?, ?)",
            ("Demo site", str(tmp_path)),
        )
        pid = cur.lastrowid
        conn.commit()
    finally:
        conn.close()
    return pid


def _backend_app(counter):
    def record(request):
        counter.append((
            request.raw_path,
            request.path_qs,
            request.headers.get("X-Forwarded-For"),
        ))

    async def index(request):
        record(request)
        return web.Response(text="hello from backend", status=200)

    async def broken(request):
        record(request)
        return web.Response(text="backend error", status=500)

    async def weak(request):
        record(request)
        return web.Response(
            text="weak backend headers",
            headers={
                "Content-Security-Policy": "*",
                "X-Frame-Options": "ALLOWALL",
            },
        )

    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/broken", broken)
    app.router.add_get("/weak", weak)
    app.router.add_route("*", "/{tail:.*}", index)
    return app


def _trip_and_enable(breaker):
    breaker.set_enabled(True)
    breaker.trip("demo trip")


async def _with_clients(project_id, configure=None):
    counter = []
    backend = TestClient(TestServer(_backend_app(counter)))
    await backend.start_server()
    guard = None
    try:
        app = create_guard_app(str(backend.make_url("/")).rstrip("/"), project_id)
        if configure:
            configure(app[BREAKER_KEY])
        guard = TestClient(TestServer(app))
        await guard.start_server()
        yield guard, counter
    finally:
        if guard is not None:
            await guard.close()
        await backend.close()


def _run(coro):
    return asyncio.run(coro)


def test_normal_request_is_forwarded_with_security_headers(project_id):
    async def scenario():
        async for guard, counter in _with_clients(project_id):
            response = await guard.get("/?page=2")
            assert response.status == 200
            assert await response.text() == "hello from backend"
            assert response.headers["X-Content-Type-Options"] == "nosniff"
            assert "default-src 'self'" in response.headers["Content-Security-Policy"]
            assert counter == [("/?page=2", "/?page=2", "127.0.0.1")]

    _run(scenario())


def test_detect_mode_logs_suspicious_request_but_allows_it(project_id):
    async def scenario():
        async for guard, counter in _with_clients(
            project_id, lambda b: b.update_settings(enabled=1, mode="detect")
        ):
            response = await guard.get("/?q=%3Cscript%3Ealert(1)%3C/script%3E")
            assert response.status == 200
            assert counter
            conn = get_db_connection()
            try:
                rows = conn.execute(
                    "SELECT rule_id FROM guard_events WHERE rule_id = 'xss_script'"
                ).fetchall()
            finally:
                conn.close()
            assert rows

    _run(scenario())


def test_block_mode_returns_429_and_never_queues(project_id):
    async def scenario():
        def configure(breaker):
            breaker.update_settings(
                enabled=1, mode="block",
                ip_limit_requests=1, ip_limit_window_s=60, ip_block_s=60,
            )

        async for guard, counter in _with_clients(project_id, configure):
            first = await guard.get("/")
            assert first.status == 200
            second = await guard.get("/")
            assert second.status == 429
            assert await second.text() and "too quickly" in await second.text()
            assert len(counter) == 1  # the blocked request never reached the backend

    _run(scenario())


def test_open_breaker_returns_503(project_id):
    async def scenario():
        async for guard, counter in _with_clients(project_id, _trip_and_enable):
            response = await guard.get("/")
            assert response.status == 503
            assert response.headers.get("Retry-After")
            assert not counter

    _run(scenario())


def test_backend_5xx_is_forwarded_and_recorded(project_id):
    async def scenario():
        async for guard, counter in _with_clients(project_id):
            response = await guard.get("/broken")
            assert response.status == 500
            assert counter == [("/broken", "/broken", "127.0.0.1")]

    _run(scenario())


def test_dead_backend_returns_502(project_id):
    async def scenario():
        app = create_guard_app("http://127.0.0.1:1", project_id)
        guard = TestClient(TestServer(app))
        await guard.start_server()
        try:
            response = await guard.get("/")
            assert response.status == 502
        finally:
            await guard.close()

    _run(scenario())


def test_encoded_path_is_forwarded_without_decoding(project_id):
    async def scenario():
        async for guard, counter in _with_clients(project_id):
            response = await guard.get("/a%3Fb?q=1")
            assert response.status == 200
            # aiohttp's raw_path includes the query string; it must not be
            # decoded into a real '?' delimiter or appended a second time.
            assert counter[0][0] == "/a%3Fb?q=1"
            assert counter[0][1] == "/a%3Fb?q=1"

    _run(scenario())


def test_guard_security_headers_override_backend(project_id):
    async def scenario():
        async for guard, _counter in _with_clients(project_id):
            response = await guard.get("/weak")
            assert response.status == 200
            assert response.headers["Content-Security-Policy"] == SECURITY_HEADERS["Content-Security-Policy"]
            assert response.headers["X-Frame-Options"] == "DENY"

    _run(scenario())
