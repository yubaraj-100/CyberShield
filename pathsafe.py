"""Safe checks for project folders before CyberShield will read them."""
import os
from pathlib import Path

MAX_PATH_LENGTH = 500


class PathNotAllowed(ValueError):
    """The folder is not safe to use. The message is safe to show to the user."""


def _protected_locations():
    """System folders that must never be registered (this folder and everything inside)."""
    if os.name == "nt":
        names = ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData")
        return [os.environ[name] for name in names if os.environ.get(name)]
    return ["/etc", "/bin", "/sbin", "/usr", "/lib", "/boot", "/dev", "/proc", "/sys", "/root"]


def _is_same_or_inside(path, parent):
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def validate_project_path(raw_path):
    """Return the real, absolute Path of a safe project folder, or raise PathNotAllowed."""
    if not isinstance(raw_path, str):
        raise PathNotAllowed("Folder path must be text.")
    text = raw_path.strip()
    if not text:
        raise PathNotAllowed("Folder path is empty.")
    if len(text) > MAX_PATH_LENGTH:
        raise PathNotAllowed("Folder path is too long.")
    if "\x00" in text:
        raise PathNotAllowed("Folder path contains invalid characters.")

    # Checked as text BEFORE touching the disk, so no network access can happen.
    if text.startswith("\\\\") or (os.name == "nt" and text.startswith("//")):
        raise PathNotAllowed("Network paths are not allowed. Use a folder on this computer.")
    if not os.path.isabs(text):
        raise PathNotAllowed("Use the full path of the folder, for example C:\\Projects\\my_app.")

    absolute = os.path.abspath(text)   # removes "." and ".." parts
    real = os.path.realpath(absolute)  # follows symlinks and junctions
    if os.path.normcase(absolute) != os.path.normcase(real):
        raise PathNotAllowed(
            "The path goes through a symbolic link, junction or shortcut. Use the real folder path."
        )

    folder = Path(real)
    if not folder.is_dir():
        raise PathNotAllowed("The folder does not exist, or it is not a folder.")
    if folder.parent == folder:
        raise PathNotAllowed("A whole drive cannot be registered. Choose a project folder.")
    if folder == Path(os.path.realpath(Path.home())):
        raise PathNotAllowed("Your whole home folder cannot be registered. Choose a project folder.")
    for place in _protected_locations():
        if _is_same_or_inside(folder, Path(os.path.realpath(place))):
            raise PathNotAllowed("System folders cannot be registered.")
    return folder