"""Shield Breaker: a two-level circuit breaker for the Guard reverse proxy.

Level 1 blocks one abusive IP with 429 + a temporary block.
Level 2 takes the whole site offline with 503 when traffic, connections,
blocked IPs or backend latency stay unhealthy. Requests already in progress
are never cancelled: the breaker only closes the door to new requests.
"""
import ipaddress
import json
import logging
import math
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from db import get_db_connection

logger = logging.getLogger("cybershield")

HALF_OPEN_PROBES = 3
MANY_BLOCKED_IPS = 10

WRITABLE_SETTINGS = {
    "enabled", "mode", "allowlist",
    "ip_limit_requests", "ip_limit_window_s", "ip_block_s",
    "site_max_rps", "site_max_connections", "site_max_latency_ms",
    "sustain_s", "cooldown_initial_s", "cooldown_max_s",
}


def _utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_after(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=int(seconds))).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


class ShieldBreaker:
    def __init__(self, project_id, trusted_proxies=(), clock=None):
        self.project_id = int(project_id)
        self.trusted_proxies = tuple(trusted_proxies or ())
        self.clock = clock or time.monotonic
        self._lock = threading.RLock()
        self._ip_hits = defaultdict(deque)
        self._site_hits = deque()
        self._latencies = deque()  # (timestamp, milliseconds)
        self._active = 0
        self._open_since = None
        self._probes_used = 0
        self._probes_passed = 0
        initial = self.settings()
        self._observed_state = initial["state"]
        self._observed_state_changed_at = initial["state_changed_at"]
        self._observed_state_version = self._state_version()
        if initial["state"] == "open":
            # A restart starts the cooldown now: safer to stay open a little longer.
            self._open_since = self.clock()

    # ---------- settings ----------

    def settings(self):
        conn = get_db_connection()
        try:
            row = conn.execute(
                "SELECT * FROM breaker_settings WHERE project_id = ?",
                (self.project_id,),
            ).fetchone()
            if row is None:
                with conn:
                    conn.execute(
                        "INSERT OR IGNORE INTO breaker_settings (project_id) VALUES (?)",
                        (self.project_id,),
                    )
                row = conn.execute(
                    "SELECT * FROM breaker_settings WHERE project_id = ?",
                    (self.project_id,),
                ).fetchone()
            return dict(row)
        finally:
            conn.close()

    def _state_version(self):
        """Monotonic version from state-change events, shared across processes."""
        conn = get_db_connection()
        try:
            row = conn.execute(
                "SELECT COALESCE(MAX(id), 0) AS version FROM breaker_events "
                "WHERE project_id = ?",
                (self.project_id,),
            ).fetchone()
            return int(row["version"] if row else 0)
        finally:
            conn.close()

    def _refresh_observed(self):
        """Mark the current database state as already handled by this instance."""
        settings = self.settings()
        with self._lock:
            self._observed_state = settings["state"]
            self._observed_state_changed_at = settings["state_changed_at"]
            self._observed_state_version = self._state_version()

    def _sync_state(self):
        """Adopt a state change made by another process (e.g. the dashboard)."""
        settings = self.settings()
        version = self._state_version()
        with self._lock:
            unchanged = (
                version == self._observed_state_version
                and settings["state"] == self._observed_state
                and settings["state_changed_at"] == self._observed_state_changed_at
            )
            if unchanged:
                return settings
            # An externally applied trip has its own fresh cooldown; an external
            # reset must immediately clear any in-memory open/probe state.
            if settings["state"] == "open":
                self._open_since = self.clock()
            else:
                self._open_since = None
            self._probes_used = 0
            self._probes_passed = 0
            self._observed_state = settings["state"]
            self._observed_state_changed_at = settings["state_changed_at"]
            self._observed_state_version = version
        return settings

    def update_settings(self, **updates):
        updates = {k: v for k, v in updates.items() if k in WRITABLE_SETTINGS}
        if not updates:
            return self.settings()
        if "enabled" in updates:
            updates["enabled"] = 1 if updates["enabled"] else 0
        if "mode" in updates and updates["mode"] not in ("detect", "block"):
            raise ValueError("Mode must be 'detect' or 'block'.")
        if "cooldown_initial_s" in updates or "cooldown_max_s" in updates:
            current = self.settings()
            initial = int(updates.get("cooldown_initial_s", current["cooldown_initial_s"]))
            maximum = int(updates.get("cooldown_max_s", current["cooldown_max_s"]))
            if initial < 1 or maximum < 1:
                raise ValueError("Cooldown values must be positive seconds.")
            if maximum < initial:
                raise ValueError("Maximum cooldown must be at least initial cooldown.")
        if "allowlist" in updates:
            updates["allowlist"] = json.dumps(list(updates["allowlist"]))
        assignments = ", ".join(f"{name} = ?" for name in updates)
        conn = get_db_connection()
        try:
            with conn:
                conn.execute(
                    f"UPDATE breaker_settings SET {assignments} WHERE project_id = ?",
                    (*updates.values(), self.project_id),
                )
        finally:
            conn.close()
        return self.settings()

    def set_enabled(self, enabled):
        return self.update_settings(enabled=bool(enabled))

    def set_mode(self, mode):
        return self.update_settings(mode=mode)

    def allowlist(self):
        raw = self.settings().get("allowlist") or "[]"
        try:
            values = json.loads(raw)
            return [str(v) for v in values] if isinstance(values, list) else []
        except (TypeError, ValueError):
            return []

    def set_allowlist(self, entries):
        clean = []
        for entry in entries or []:
            text = str(entry).strip()
            if not text:
                continue
            try:
                ipaddress.ip_network(text, strict=False)
                clean.append(text)
            except ValueError:
                continue
        return self.update_settings(allowlist=clean)

    def ip_allowed(self, ip):
        try:
            address = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return False
        for entry in self.allowlist():
            try:
                if "/" in entry:
                    if address in ipaddress.ip_network(entry, strict=False):
                        return True
                elif address == ipaddress.ip_address(entry):
                    return True
            except ValueError:
                continue
        return False

    # ---------- events and blocks ----------

    def _log_guard(self, ip, event_type, action, method, path, rule_id, detail):
        try:
            conn = get_db_connection()
            with conn:
                conn.execute(
                    """INSERT INTO guard_events
                       (project_id, event_type, action, source_ip, method, path, rule_id, detail)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (self.project_id, event_type, action, ip, method, path, rule_id, detail),
                )
        except Exception:
            logger.exception("Could not write Guard event")
        finally:
            try:
                conn.close()
            except UnboundLocalError:
                pass

    def _log_state(self, from_state, to_state, reason, cooldown_s=None):
        sources = []
        with self._lock:
            for ip, hits in self._ip_hits.items():
                if hits:
                    sources.append(f"{ip} ({len(hits)})")
        sources.sort(key=lambda s: -int(s.rsplit("(", 1)[-1].rstrip(")")))
        conn = get_db_connection()
        try:
            with conn:
                conn.execute(
                    """INSERT INTO breaker_events
                       (project_id, from_state, to_state, reason, top_sources, cooldown_s)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (self.project_id, from_state, to_state, reason,
                     ", ".join(sources[:5]) or None, cooldown_s),
                )
        finally:
            conn.close()

    def prune_blocks(self):
        conn = get_db_connection()
        try:
            with conn:
                conn.execute(
                    "DELETE FROM blocked_ips WHERE project_id = ? AND expires_at <= ?",
                    (self.project_id, _utc_now()),
                )
        finally:
            conn.close()

    def is_ip_blocked(self, ip):
        conn = get_db_connection()
        try:
            return conn.execute(
                """SELECT 1 FROM blocked_ips
                   WHERE project_id = ? AND ip = ? AND expires_at > ? LIMIT 1""",
                (self.project_id, ip, _utc_now()),
            ).fetchone() is not None
        finally:
            conn.close()

    def blocked_count(self):
        conn = get_db_connection()
        try:
            return conn.execute(
                "SELECT COUNT(*) FROM blocked_ips WHERE project_id = ? AND expires_at > ?",
                (self.project_id, _utc_now()),
            ).fetchone()[0]
        finally:
            conn.close()

    def block_ip(self, ip, reason, method=None, path=None):
        seconds = int(self.settings()["ip_block_s"])
        conn = get_db_connection()
        try:
            with conn:
                conn.execute(
                    """INSERT INTO blocked_ips (project_id, ip, reason, expires_at)
                       VALUES (?, ?, ?, ?)""",
                    (self.project_id, ip, reason[:500], _utc_after(seconds)),
                )
        finally:
            conn.close()
        self._log_guard(ip, "rate_limit", "blocked", method, path, "level_1", reason)
        return seconds

    # ---------- state machine ----------

    def _set_state(self, state, cooldown_s=None):
        conn = get_db_connection()
        try:
            with conn:
                conn.execute(
                    """UPDATE breaker_settings
                       SET state = ?, current_cooldown_s = ?, state_changed_at = ?
                       WHERE project_id = ?""",
                    (state, cooldown_s if cooldown_s is not None
                     else self.settings()["current_cooldown_s"], _utc_now(), self.project_id),
                )
        finally:
            conn.close()

    def trip(self, reason, manual=False, repeat=False):
        settings = self.settings()
        from_state = settings["state"]
        if repeat:
            cooldown = min(
                max(int(settings["current_cooldown_s"]) * 2, int(settings["cooldown_initial_s"])),
                int(settings["cooldown_max_s"]),
            )
        else:
            cooldown = int(settings["cooldown_initial_s"])
        with self._lock:
            self._set_state("open", cooldown)
            self._open_since = self.clock()
            self._probes_used = 0
            self._probes_passed = 0
        self._log_state(from_state, "open", f"{'Manual trip' if manual else 'Auto trip'}: {reason}", cooldown)
        self._log_guard(None, "breaker", "logged", None, None, "level_2",
                        f"Shield Breaker OPEN for {cooldown}s: {reason}")
        self._refresh_observed()
        return cooldown

    def reset(self, reason="manual reset"):
        settings = self.settings()
        from_state = settings["state"]
        with self._lock:
            self._set_state("closed", int(settings["cooldown_initial_s"]))
            self._open_since = None
            self._probes_used = 0
            self._probes_passed = 0
        if from_state != "closed":
            self._log_state(from_state, "closed", reason, None)
        self._refresh_observed()
        return self.settings()

    def _maybe_half_open(self):
        settings = self._sync_state()
        if settings["state"] != "open" or self._open_since is None:
            return settings
        if self.clock() - self._open_since >= int(settings["current_cooldown_s"]):
            with self._lock:
                self._set_state("half_open")
                self._probes_used = 0
                self._probes_passed = 0
            self._log_state("open", "half_open", "Cooldown finished; testing a few requests")
            self._refresh_observed()
            settings = self.settings()
        return settings

    # ---------- request path ----------

    def note_connection_start(self):
        with self._lock:
            self._active += 1

    def note_connection_end(self):
        with self._lock:
            self._active = max(0, self._active - 1)

    def note_backend(self, latency_ms, ok=True):
        """Called after a forwarded response. Drives half-open and failure trips."""
        settings = self._sync_state()
        with self._lock:
            self._latencies.append((self.clock(), float(latency_ms)))
            while self._latencies and self.clock() - self._latencies[0][0] > int(settings["sustain_s"]):
                self._latencies.popleft()
            if settings["state"] != "half_open":
                return
            healthy = ok and float(latency_ms) <= int(settings["site_max_latency_ms"])
            if healthy:
                self._probes_passed += 1
                if self._probes_passed >= HALF_OPEN_PROBES:
                    self.reset("half-open probes were healthy")
            else:
                self.trip("a half-open probe failed", repeat=True)

    def note_backend_error(self):
        """A connection error counts as a slow/failed backend probe."""
        settings = self.settings()
        self.note_backend(int(settings["site_max_latency_ms"]) + 1, ok=False)

    def evaluate(self, ip, suspicious_rules, method=None, path=None, now=None):
        """Return {'decision': allow|rate_limited|site_open, 'reasons': [...]}."""
        settings = self.settings()
        if not settings["enabled"]:
            return {"decision": "allow", "reasons": []}
        if self.ip_allowed(ip):
            return {"decision": "allow", "reasons": ["allowlisted"]}

        current = self.clock() if now is None else now
        reasons = []
        self.prune_blocks()
        settings = self._maybe_half_open()
        state = settings["state"]

        # A closed site wins over per-IP penalties. When the breaker is open
        # nobody is served, including an IP that is still in its own cool-down,
        # so every new request gets the clear 503 page.
        if state == "open":
            elapsed = max(0.0, current - self._open_since) if self._open_since is not None else 0.0
            remaining = max(1, math.ceil(int(settings["current_cooldown_s"]) - elapsed))
            return {
                "decision": "site_open",
                "reasons": ["Shield Breaker is open while the site cools down."],
                "retry_after": remaining,
            }

        if self.is_ip_blocked(ip):
            return {
                "decision": "rate_limited",
                "reasons": ["This IP is temporarily blocked."],
                "retry_after": max(1, int(settings["ip_block_s"])),
            }

        if state == "half_open":
            with self._lock:
                if self._probes_used >= HALF_OPEN_PROBES:
                    return {
                        "decision": "site_open",
                        "reasons": ["Waiting for half-open probe results."],
                        "retry_after": 5,
                    }
                self._probes_used += 1

        # Level 1: per-visitor rate limit.
        window = int(settings["ip_limit_window_s"])
        with self._lock:
            hits = self._ip_hits[ip]
            while hits and current - hits[0] > window:
                hits.popleft()
            hits.append(current)
            count = len(hits)
        if count > int(settings["ip_limit_requests"]):
            reason = f"Too many requests from one visitor ({count} in {window}s)."
            reasons.append(reason)
            if settings["mode"] == "block":
                retry = self.block_ip(ip, reason, method, path)
                return {"decision": "rate_limited", "reasons": reasons, "retry_after": retry}
            self._log_guard(ip, "rate_limit", "logged", method, path, "level_1", reason)

        # Level 2: whole-site health, sustained over the configured window.
        sustain = int(settings["sustain_s"])
        with self._lock:
            while self._site_hits and current - self._site_hits[0] > sustain:
                self._site_hits.popleft()
            self._site_hits.append(current)
            active = self._active
            latencies = [ms for ts, ms in self._latencies if current - ts <= sustain]
        rps = len(self._site_hits) / sustain
        blocked = self.blocked_count()
        avg_latency = sum(latencies) / len(latencies) if latencies else 0
        health_reasons = []
        if rps > int(settings["site_max_rps"]):
            health_reasons.append(f"total traffic {rps:.1f} req/s")
        if active > int(settings["site_max_connections"]):
            health_reasons.append(f"{active} simultaneous connections")
        if blocked >= MANY_BLOCKED_IPS:
            health_reasons.append(f"{blocked} blocked IPs")
        if latencies and avg_latency > int(settings["site_max_latency_ms"]):
            health_reasons.append(f"backend latency {avg_latency:.0f} ms")
        if health_reasons:
            reason = "Unhealthy site: " + ", ".join(health_reasons) + "."
            reasons.append(reason)
            if settings["mode"] == "block":
                cooldown = self.trip(reason)
                return {
                    "decision": "site_open",
                    "reasons": reasons,
                    "retry_after": cooldown,
                }
            self._log_guard(ip, "breaker_alert", "logged", method, path, "level_2", reason)

        return {"decision": "allow", "reasons": reasons}
