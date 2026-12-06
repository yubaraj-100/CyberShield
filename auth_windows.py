"""Windows account authentication for the local CyberShield dashboard.

CyberShield never stores a Windows password or a hash of it. The user types the
Windows username and password, Windows validates the credential through the
LogonUserW API, and only the resulting account name is kept in the web session.

This module is deliberately small and local-only. It refuses to claim success
when it is not running on Windows, and it never logs the supplied password.
"""
import ctypes
import os

# LogonUserW logon types.
LOGON32_LOGON_INTERACTIVE = 2
LOGON32_PROVIDER_DEFAULT = 0

ERROR_MESSAGES = {
    1326: "Invalid Windows username or password.",
    1330: "This Windows account's password has expired.",
    1331: "This Windows account is disabled.",
    1327: "This Windows account is not allowed to log on.",
    1385: "This Windows account is not allowed to log on.",
    1907: "The Windows password must be changed before signing in.",
}


def is_windows():
    return os.name == "nt"


def current_windows_user():
    """Best-effort display name for the signed-in Windows account."""
    domain = os.environ.get("USERDOMAIN", "")
    user = os.environ.get("USERNAME", "")
    if domain and user:
        return f"{domain}\\{user}"
    return user or "Windows user"


def _split_username(username):
    """Split DOMAIN\\user or a bare local username.

    A user principal name (user@domain) is returned unchanged with no domain,
    because LogonUserW requires the UPN in the username argument and NULL in the
    domain argument.
    """
    username = (username or "").strip()
    if "\\" in username:
        domain, user = username.split("\\", 1)
        return domain, user
    return None, username


def verify_windows_credentials(username, password):
    """Ask Windows whether *username* and *password* are valid.

    Returns ``(True, canonical_name, None)`` on success and
    ``(False, None, safe_error)`` on failure. The password is never stored.
    """
    if not is_windows():
        return False, None, "Windows authentication is only available on Windows."

    domain, user = _split_username(username)
    if not user or not password:
        return False, None, "Enter your Windows username and password."

    # ctypes.wintypes cannot be imported on non-Windows systems, so it is only
    # loaded after the is_windows() guard above.
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    logon_user = advapi32.LogonUserW
    logon_user.argtypes = [
        wintypes.LPCWSTR,  # username
        wintypes.LPCWSTR,  # domain (NULL = local machine or UPN)
        wintypes.LPCWSTR,  # password
        wintypes.DWORD,    # logon type
        wintypes.DWORD,    # provider
        ctypes.POINTER(wintypes.HANDLE),
    ]
    logon_user.restype = wintypes.BOOL

    token = wintypes.HANDLE()
    ok = logon_user(
        user,
        domain,
        password,
        LOGON32_LOGON_INTERACTIVE,
        LOGON32_PROVIDER_DEFAULT,
        ctypes.byref(token),
    )
    if not ok:
        error = ctypes.get_last_error()
        return False, None, ERROR_MESSAGES.get(
            error, "Windows could not verify this account."
        )

    # Close the token immediately; CyberShield only needed the verification.
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle(token)

    canonical = f"{domain}\\{user}" if domain else user
    return True, canonical, None
