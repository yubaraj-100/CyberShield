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
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        return bool(is_junction() if is_junction is not None else False)
    except OSError:
        return True


def discover_files(target_path):
    """Return the safe file list and statistics for *target_path*.

    Only real files that resolve inside the project are returned. Files or
    folders that are symlinks/junctions, resolve outside the project, or live
    in SKIP_DIRS are ignored. Either every limit is respected or
    ProjectTooLarge is raised; no file contents are read here.
    """
    root = Path(target_path)
    if not root.is_dir():
        raise ProjectTooLarge("Project folder does not exist or is not a folder.")

    root_resolved = root.resolve()
    files = []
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
            depth = len(current.resolve().relative_to(root_resolved).parts) + 1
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
                resolved = path.resolve()
                resolved.relative_to(root_resolved)  # never scan outside the project
                size = path.stat().st_size
            except (ValueError, OSError):
                skipped_links += 1
                continue

            files.append(path)
            total_bytes += size
            if len(files) > MAX_FILES:
                raise ProjectTooLarge(f"Project has more than {MAX_FILES} files.")
            if size > MAX_FILE_BYTES:
                raise ProjectTooLarge(
                    f"A file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB: {name}."
                )
            if total_bytes > MAX_TOTAL_BYTES:
                raise ProjectTooLarge(
                    f"Project is larger than {MAX_TOTAL_BYTES // (1024 * 1024)} MB."
                )

    stats = {
        "files": len(files),
        "total_bytes": total_bytes,
        "skipped_links": skipped_links,
    }
    return files, stats


def check_limits(target_path):
    """Count the readable files under *target_path* or raise ProjectTooLarge.

    Returns a small dictionary of statistics. Directories in SKIP_DIRS and
    symlinks are ignored, exactly like the scanners ignore them.
    """
    _, stats = discover_files(target_path)
    return stats
