import pytest

import breaker as breaker_module
from breaker import ShieldBreaker
from db import get_db_connection


@pytest.fixture
def project_id(tmp_path):
    conn = get_db_connection()
    try:
        cur = conn.execute(
            "INSERT INTO projects (name, root_path) VALUES (?, ?)",
            ("Guard target", str(tmp_path)),
        )
        pid = cur.lastrowid
        conn.commit()
    finally:
        conn.close()
    return pid


@pytest.fixture
def clock_state():
    return [1000.0]


@pytest.fixture
def clock(clock_state):
    return lambda: clock_state[0]


@pytest.fixture
def guarded(project_id, clock):
    b = ShieldBreaker(project_id, clock=clock)
    b.set_enabled(True)
    b.set_mode("block")
    b.update_settings(
        ip_limit_requests=2,
        ip_limit_window_s=10,
        ip_block_s=60,
        site_max_rps=3,
        site_max_connections=100,
        site_max_latency_ms=1000,
        sustain_s=1,
        cooldown_initial_s=10,
        cooldown_max_s=40,
    )
    return b


def _rows(query, params=()):
    conn = get_db_connection()
    try:
        return conn.execute(query, params).fetchall()
    finally:
        conn.close()


def test_breaker_is_off_by_default(project_id):
    b = ShieldBreaker(project_id)
    assert b.settings()["enabled"] == 0
    assert b.settings()["state"] == "closed"
    assert b.evaluate("1.2.3.4", [])["decision"] == "allow"


def test_level_one_blocks_an_ip_after_limit(guarded):
    assert guarded.evaluate("10.0.0.1", [])["decision"] == "allow"
    assert guarded.evaluate("10.0.0.1", [])["decision"] == "allow"
    result = guarded.evaluate("10.0.0.1", [], "GET", "/")
    assert result["decision"] == "rate_limited"
    assert result["retry_after"] == 60
    assert len(_rows("SELECT * FROM blocked_ips")) == 1
    assert _rows("SELECT action FROM guard_events WHERE action = 'blocked'")


def test_expired_block_is_pruned(guarded, clock_state):
    guarded.evaluate("10.0.0.1", [])
    guarded.evaluate("10.0.0.1", [])
    guarded.evaluate("10.0.0.1", [])
    conn = get_db_connection()
    with conn:
        conn.execute("UPDATE blocked_ips SET expires_at = '2000-01-01T00:00:00Z'")
    conn.close()
    clock_state[0] += 11  # the rate-limit window has also passed
    assert guarded.evaluate("10.0.0.1", [])["decision"] == "allow"
    assert len(_rows("SELECT * FROM blocked_ips")) == 0


def test_level_two_trips_on_sustained_site_load(guarded):
    for i in range(1, 6):
        result = guarded.evaluate(f"10.0.0.{i}", [])
    assert result["decision"] == "site_open"
    assert guarded.settings()["state"] == "open"
    events = _rows("SELECT reason FROM breaker_events")
    assert events and "Unhealthy site" in events[-1]["reason"]


def test_half_open_recovers_after_cooldown(guarded, clock_state):
    guarded.trip("test trip")
    assert guarded.evaluate("10.0.0.9", [])["decision"] == "site_open"
    clock_state[0] += 11
    assert guarded.evaluate("10.0.0.9", [])["decision"] == "allow"
    assert guarded.settings()["state"] == "half_open"
    for _ in range(3):
        guarded.note_backend(50, ok=True)
    assert guarded.settings()["state"] == "closed"


def test_failed_half_open_probe_reopens_with_longer_cooldown(guarded, clock_state):
    guarded.trip("test trip")
    clock_state[0] += 11
    guarded.evaluate("10.0.0.9", [])
    previous = guarded.settings()["current_cooldown_s"]
    guarded.note_backend(5000, ok=False)
    settings = guarded.settings()
    assert settings["state"] == "open"
    assert settings["current_cooldown_s"] > previous


def test_allowlist_always_reaches_the_dashboard(guarded):
    guarded.set_allowlist(["192.168.1.10", "10.20.0.0/16"])
    for _ in range(10):
        assert guarded.evaluate("192.168.1.10", [])["decision"] == "allow"
        assert guarded.evaluate("10.20.5.7", [])["decision"] == "allow"


def test_manual_trip_and_reset(guarded):
    guarded.trip("owner pressed the button", manual=True)
    assert guarded.settings()["state"] == "open"
    guarded.reset()
    assert guarded.settings()["state"] == "closed"
    assert any("manual" in r["reason"].lower() for r in _rows("SELECT reason FROM breaker_events"))


def test_in_progress_requests_are_not_cancelled(guarded):
    guarded.note_connection_start()
    guarded.note_connection_start()
    guarded.trip("test")
    guarded.note_connection_end()
    assert guarded._active == 1
    guarded.note_connection_end()
    assert guarded._active == 0


def test_open_site_beats_an_existing_ip_block(guarded):
    """A tripped breaker must show 503 even to an IP already serving a 429."""
    for _ in range(3):
        guarded.evaluate("10.0.0.7", [])
    assert guarded.evaluate("10.0.0.7", [])["decision"] == "rate_limited"
    assert guarded.is_ip_blocked("10.0.0.7")

    guarded.trip("manual trip while an IP is blocked", manual=True)
    result = guarded.evaluate("10.0.0.7", [])
    assert result["decision"] == "site_open"
    assert result["retry_after"] == 10

    guarded.reset()
    assert guarded.evaluate("10.0.0.7", [])["decision"] == "rate_limited"


def test_retry_after_shows_remaining_cooldown(guarded, clock_state):
    guarded.trip("test trip")
    result = guarded.evaluate("10.0.0.9", [])
    assert result["retry_after"] == 10
    clock_state[0] += 4
    result = guarded.evaluate("10.0.0.9", [])
    assert result["decision"] == "site_open"
    assert result["retry_after"] == 6


def test_external_trip_from_dashboard_is_synchronized(project_id, clock, clock_state):
    """A second ShieldBreaker instance (the dashboard) must drive Guard too."""
    guard_breaker = ShieldBreaker(project_id, clock=clock)
    guard_breaker.set_enabled(True)
    guard_breaker.set_mode("block")
    guard_breaker.update_settings(cooldown_initial_s=10, cooldown_max_s=40)

    dashboard_breaker = ShieldBreaker(project_id)
    dashboard_breaker.trip("Manual trip from dashboard", manual=True)

    result = guard_breaker.evaluate("10.0.0.9", [])
    assert result["decision"] == "site_open"
    assert result["retry_after"] == 10

    clock_state[0] += 11
    assert guard_breaker.evaluate("10.0.0.9", [])["decision"] == "allow"
    assert guard_breaker.settings()["state"] == "half_open"


def test_external_reset_from_dashboard_is_synchronized(project_id, clock):
    guard_breaker = ShieldBreaker(project_id, clock=clock)
    guard_breaker.set_enabled(True)
    guard_breaker.set_mode("block")
    guard_breaker.trip("test trip")
    assert guard_breaker.evaluate("10.0.0.9", [])["decision"] == "site_open"

    dashboard_breaker = ShieldBreaker(project_id)
    dashboard_breaker.reset("Manual reset from dashboard")
    assert guard_breaker.evaluate("10.0.0.9", [])["decision"] == "allow"
