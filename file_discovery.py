"""Read-only file discovery with hard limits.

CyberShield never opens a project file for scanning here: it only counts files
and reads their sizes, so a huge or deeply nested project cannot exhaust the
machine or the database. Symlinks and junctions are never followed.
"""
import os
from pathlib import Path

# Folders that are never read or scanned. Kept here so file discovery and all
# scanner wrappers share exactly one exclusion list.
SKIP_DIRS = (
    ".git", ".venv", "venv", "env", "node_modules", "dist", "build",
    "__pycache__", ".tox", ".mypy_cache", ".pytest_cache",
)

MAX_FILES = 2000
MAX_TOTAL_BYTES = 50 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 12


class ProjectTooLarge(Exception):
    """The project exceeds a safe limit. The message is safe to show to a user."""


def _is_link(path):
    try:
        return path.is_symlink()
    except OSError:
        return True


def check_limits(target_path):
    """Count the readable files under *target_path* or raise ProjectTooLarge.

    Returns a small dictionary of statistics. Directories in SKIP_DIRS and
    symlinks are ignored, exactly like the scanners ignore them.
    """
    root = Path(target_path)
    if not root.is_dir():
        raise ProjectTooLarge("Project folder does not exist or is not a folder.")

    files = 0
    total_bytes = 0
    skipped_links = 0

    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        # Prune in place so os.walk does not descend into these folders.
        dirnames[:] = [
            name for name in dirnames
            if name not in SKIP_DIRS and not _is_link(Path(dirpath) / name)
        ]
        current = Path(dirpath)
        try:
            depth = len(current.resolve().relative_to(root.resolve()).parts) + 1
        except (ValueError, OSError):
            depth = 0
        if depth > MAX_DEPTH:
            raise ProjectTooLarge(
                f"Project folder nesting is deeper than {MAX_DEPTH} levels."
            )

        for name in filenames:
            path = current / name
            if _is_link(path):
                skipped_links += 1
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue  # unreadable metadata: skip, do not crash the scan

            files += 1
            total_bytes += size
            if files > MAX_FILES:
                raise ProjectTooLarge(f"Project has more than {MAX_FILES} files.")
            if size > MAX_FILE_BYTES:
                raise ProjectTooLarge(
                    f"A file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB: {name}."
                )
            if total_bytes > MAX_TOTAL_BYTES:
                raise ProjectTooLarge(
                    f"Project is larger than {MAX_TOTAL_BYTES // (1024 * 1024)} MB."
                )

    return {
        "files": files,
        "total_bytes": total_bytes,
        "skipped_links": skipped_links,
    }
