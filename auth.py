"""Login for the local CyberShield dashboard.

Two local-only paths are supported:

* **Windows** — ``LogonUserW`` verifies a local Windows account. This is the
  default and stores no password or hash.
* **Local credential** — for Microsoft-account machines, where ``LogonUserW``
  cannot check the online password. The password is stored only as a salted
  PBKDF2-SHA256 hash (see auth_local.py).

Only the account name is held in Flask's signed, HttpOnly session cookie. The
only other state here is a short in-memory failure counter per client, so a
local user cannot try unlimited passwords without waiting.
"""
import ipaddress
import threading
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from flask import (
    Blueprint, abort, current_app, flash, jsonify, redirect, render_template,
    request, session, url_for,
)

import auth_local
import auth_windows
from forms import LocalSetupForm, LogoutForm, WindowsLoginForm

auth_bp = Blueprint("auth", __name__)

# Endpoints that never require a login. Static files are needed by the login page.
PUBLIC_ENDPOINTS = {"auth.login", "auth.setup", "health_check", "static"}
_LOGIN_FAILURES = defaultdict(deque)
_FAILURES_LOCK = threading.Lock()


def current_user():
    return session.get("windows_user")


def _client_key():
    return request.remote_addr or "127.0.0.1"


def _failure_window():
    return int(current_app.config.get("LOGIN_FAILURE_WINDOW_S", 300))


def _max_failures():
    return int(current_app.config.get("LOGIN_MAX_FAILURES", 5))


def _prune_failures(key, now):
    failures = _LOGIN_FAILURES[key]
    cutoff = now - _failure_window()
    while failures and failures[0] <= cutoff:
        failures.popleft()
    if not failures:
        _LOGIN_FAILURES.pop(key, None)


def _is_rate_limited():
    key = _client_key()
    now = time.monotonic()
    with _FAILURES_LOCK:
        _prune_failures(key, now)
        return len(_LOGIN_FAILURES.get(key, ())) >= _max_failures()


def _record_failure():
    key = _client_key()
    now = time.monotonic()
    with _FAILURES_LOCK:
        _prune_failures(key, now)
        _LOGIN_FAILURES[key].append(now)


def _clear_failures():
    with _FAILURES_LOCK:
        _LOGIN_FAILURES.pop(_client_key(), None)


def _is_loopback_request():
    """Setup is only offered to the machine itself, never a forwarded client."""
    address = request.remote_addr
    if not address:
        return False
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def safe_next_url(target):
    """Only allow a local relative path, so login cannot become an open redirect."""
    if not target:
        return None
    target = target.strip()
    if not target.startswith("/") or target.startswith("//"):
        return None
    if "\\" in target or any(ord(char) < 32 for char in target):
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return None
    return target


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("dashboard.index"))

    form = WindowsLoginForm()
    if request.method == "GET":
        form.username.data = form.username.data or auth_windows.current_windows_user()

    if form.validate_on_submit():
        if _is_rate_limited():
            form.password.errors.append(
                "Too many failed attempts. Wait a few minutes and try again."
            )
        else:
            result = auth_local.verify_local_credentials(
                form.username.data, form.password.data
            )
            if result is None:
                # No local credential has been created, so Windows is the only
                # verifier. Local Windows accounts work; Microsoft-account
                # passwords cannot be checked by LogonUserW.
                result = auth_windows.verify_windows_credentials(
                    form.username.data, form.password.data
                )
            ok, canonical, error = result
            if ok:
                session.clear()
                session["windows_user"] = canonical
                session.permanent = True
                _clear_failures()
                flash(f"Signed in as {canonical}.", "success")
                return redirect(
                    safe_next_url(request.args.get("next"))
                    or url_for("dashboard.index")
                )
            _record_failure()
            form.password.errors.append(error or "Invalid username or password.")

    return render_template(
        "login.html",
        form=form,
        suggested_user=auth_windows.current_windows_user(),
        local_login_available=auth_local.has_local_credential(),
    )


@auth_bp.route("/setup", methods=["GET", "POST"])
def setup():
    """One-time creation of the hashed local fallback credential.

    It only exists while no local credential is configured and only accepts
    requests from the loopback interface. Once created it returns 404, so it
    cannot be used to add a second account later.
    """
    if current_user():
        return redirect(url_for("dashboard.index"))
    if not current_app.config.get("AUTH_SETUP_ALLOWED", True):
        abort(404)
    if auth_local.has_local_credential():
        abort(404)
    if not _is_loopback_request():
        abort(403)

    form = LocalSetupForm()
    if request.method == "GET" and not form.username.data:
        form.username.data = auth_windows.current_windows_user()

    if form.validate_on_submit():
        try:
            canonical = auth_local.set_local_password(
                form.username.data, form.new_password.data
            )
        except ValueError as exc:
            form.new_password.errors.append(str(exc))
        else:
            flash(
                f"Local password created for {canonical}. Sign in with it now.",
                "success",
            )
            return redirect(url_for("auth.login"))

    return render_template(
        "setup.html",
        form=form,
        suggested_user=auth_windows.current_windows_user(),
    )


@auth_bp.route("/logout", methods=["POST"])
def logout():
    form = LogoutForm()
    if form.validate_on_submit():
        session.clear()
        flash("Signed out.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.app_context_processor
def inject_auth_context():
    return {
        "current_windows_user": current_user(),
        "logout_form": LogoutForm(),
    }


def require_login():
    """Global before-request guard for dashboard pages and the REST API."""
    if not current_app.config.get("AUTH_REQUIRED", True):
        return None
    if request.endpoint in PUBLIC_ENDPOINTS:
        return None
    if current_user():
        return None
    if request.path.startswith("/api/"):
        return jsonify({"error": "Authentication required"}), 401
    return redirect(url_for("auth.login", next=request.path))
