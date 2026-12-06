"""Manage the CyberShield local fallback login credential.

Use this after setup, or to recover from a forgotten local password. Passwords
are read interactively and never accepted as command-line arguments, so they do
not leak into shell history or process listings.

Examples:
    python manage_auth.py show
    python manage_auth.py set-password
    python manage_auth.py clear
"""
import argparse
import getpass
import sys

import auth_local
import auth_windows
from db import init_db


def _prompt_password():
    first = getpass.getpass("New CyberShield local password: ")
    second = getpass.getpass("Repeat the password: ")
    if first != second:
        raise SystemExit("The passwords do not match; nothing was changed.")
    return first


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    set_parser = subparsers.add_parser(
        "set-password", help="create or replace the local password"
    )
    set_parser.add_argument(
        "--username",
        default=None,
        help="account name to show on the login page (default: current Windows user)",
    )

    subparsers.add_parser("show", help="show whether a local credential exists")

    clear_parser = subparsers.add_parser(
        "clear", help="delete the local credential (Windows login will be used again)"
    )
    clear_parser.add_argument(
        "--yes", action="store_true", help="skip the confirmation prompt"
    )

    args = parser.parse_args(argv)
    init_db()

    if args.command == "show":
        credential = auth_local.get_credential()
        if credential is None:
            print("No local credential is configured; Windows login is active.")
        else:
            print(f"Local username: {credential['username']}")
            print(f"Last changed:   {credential['updated_at']}")
            print("Password:       stored as a salted PBKDF2-SHA256 hash")
        return 0

    if args.command == "set-password":
        username = args.username or auth_windows.current_windows_user()
        username = input(f"Username [{username}]: ").strip() or username
        password = _prompt_password()
        try:
            canonical = auth_local.set_local_password(username, password)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(f"Local password set for {canonical}.")
        print("Only a salted PBKDF2-SHA256 hash was stored.")
        return 0

    if args.command == "clear":
        if not args.yes:
            answer = input("Delete the local credential? [y/N] ").strip().lower()
            if answer not in {"y", "yes"}:
                print("Nothing was changed.")
                return 0
        auth_local.clear_local_password()
        print("Local credential deleted; Windows login is active again.")
        return 0

    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
