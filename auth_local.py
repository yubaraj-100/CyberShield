"""Hashed local fallback credential for the CyberShield dashboard.

Windows ``LogonUserW`` can only verify credentials held in the local SAM
database. Machines whose account signs in with a Microsoft account use WAM
online authentication instead, so ``LogonUserW`` reports invalid credentials
even when the Windows password is correct.

For those machines CyberShield offers one optional local account. Only a salted
PBKDF2-SHA256 hash is stored; the plain password is never written to the
database, the session, or the logs. Windows verification remains the default
until a local credential is created.
"""
import base64
import hashlib
import hmac
import os
import sqlite3

from db import get_db_connection

SCHEME = "pbkdf2_sha256"
ITERATIONS = 600_000
SALT_BYTES = 16
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 500
MAX_USERNAME_LENGTH = 200

GENERIC_ERROR = "Invalid username or password."


def _b64encode(raw):
    return base64.b64encode(raw).decode("ascii")


def _b64decode(text):
    return base64.b64decode(text.encode("ascii"), validate=True)


def hash_password(password, *, salt=None, iterations=ITERATIONS):
    """Return a self-describing PBKDF2-SHA256 hash string."""
    salt = os.urandom(SALT_BYTES) if salt is None else salt
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return f"{SCHEME}${iterations}${_b64encode(salt)}${_b64encode(digest)}"


def verify_password(password, encoded):
    """Check a password against a stored hash without leaking timing."""
    try:
        scheme, iterations_text, salt_text, digest_text = encoded.split("$", 3)
        if scheme != SCHEME:
            return False
        iterations = int(iterations_text)
        if iterations < 1:
            return False
        salt = _b64decode(salt_text)
        expected = _b64decode(digest_text)
    except (AttributeError, TypeError, ValueError):
        return False

    actual = hashlib.pbkdf2_hmac(
        "sha256", (password or "").encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(actual, expected)


def _normalize(value):
    return (value or "").strip().casefold()


def usernames_match(configured, supplied):
    """Accept a full DOMAIN\\user or the bare username for the same account."""
    configured = _normalize(configured)
    supplied = _normalize(supplied)
    if not configured or not supplied:
        return False
    if configured == supplied:
        return True
    if "\\" not in supplied:
        return configured.rsplit("\\", 1)[-1] == supplied
    if "\\" not in configured:
        return supplied.rsplit("\\", 1)[-1] == configured
    return False


def validate_password(username, password):
    """Return a safe error message, or None when the password is acceptable."""
    if not password:
        return "Enter a password."
    if not password.strip():
        return "The password cannot be only spaces."
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Use at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"Use at most {MAX_PASSWORD_LENGTH} characters."
    if usernames_match(username, password):
        return "The password must not be the username."
    return None


def validate_username(username):
    username = (username or "").strip()
    if not username:
        return "Enter a username."
    if len(username) > MAX_USERNAME_LENGTH:
        return f"Use at most {MAX_USERNAME_LENGTH} characters."
    if any(ord(char) < 32 for char in username):
        return "The username contains control characters."
    return None


def get_credential():
    """Return the configured local credential row, or None."""
    conn = get_db_connection()
    try:
        return conn.execute(
            "SELECT username, password_hash, updated_at "
            "FROM local_credentials WHERE id = 1"
        ).fetchone()
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc).lower():
            return None
        raise
    finally:
        conn.close()


def has_local_credential():
    return get_credential() is not None


def set_local_password(username, password):
    """Create or replace the single local credential. Returns canonical name."""
    username = (username or "").strip()
    error = validate_username(username) or validate_password(username, password)
    if error:
        raise ValueError(error)

    encoded = hash_password(password)
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """INSERT INTO local_credentials (id, username, password_hash)
                   VALUES (1, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET
                       username = excluded.username,
                       password_hash = excluded.password_hash,
                       updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')""",
                (username, encoded),
            )
    finally:
        conn.close()
    return username


def clear_local_password():
    conn = get_db_connection()
    try:
        with conn:
            conn.execute("DELETE FROM local_credentials WHERE id = 1")
    finally:
        conn.close()


def verify_local_credentials(username, password):
    """Verify against the stored hash.

    Returns ``None`` when no local credential exists, so the caller can fall
    back to Windows verification. When a credential exists, only that account
    may sign in; other usernames are rejected without trying Windows.
    """
    credential = get_credential()
    if credential is None:
        return None

    # Always run the hash, even on a username mismatch, to keep the timing of
    # "wrong user" and "wrong password" similar.
    password_ok = verify_password(password or "", credential["password_hash"])
    username_ok = usernames_match(credential["username"], username)
    if username_ok and password_ok:
        return True, credential["username"], None
    return False, None, GENERIC_ERROR
