import hashlib
import os
from pathlib import Path

import pytest

from pathsafe import PathNotAllowed, validate_project_path
from scanner import run_bandit


def _system_folder():
    for candidate in (os.environ.get("SystemRoot"), "/etc"):
        if candidate and os.path.isdir(candidate):
            return candidate
    pytest.skip("No known system folder on this computer")


def test_accepts_normal_folder(tmp_path):
    folder = tmp_path / "proj"
    folder.mkdir()
    assert validate_project_path(str(folder)).samefile(folder)


def test_dotdot_is_normalised(tmp_path):
    folder = tmp_path / "proj"
    folder.mkdir()
    sneaky = str(folder / ".." / "proj")
    assert validate_project_path(sneaky).samefile(folder)


def test_rejects_bad_input():
    for bad in [None, 123, "", "   ", "relative/path", "bad\x00path", "C:\\" + "a" * 600]:
        with pytest.raises(PathNotAllowed):
            validate_project_path(bad)


def test_rejects_missing_folder(tmp_path):
    with pytest.raises(PathNotAllowed):
        validate_project_path(str(tmp_path / "does_not_exist"))


def test_rejects_file_instead_of_folder(tmp_path):
    a_file = tmp_path / "file.txt"
    a_file.write_text("hello", encoding="utf-8")
    with pytest.raises(PathNotAllowed):
        validate_project_path(str(a_file))


@pytest.mark.skipif(os.name != "nt", reason="Windows network paths only")
def test_rejects_network_paths():
    for bad in (r"\\localhost\c$\Windows", "//localhost/c$/Windows"):
        with pytest.raises(PathNotAllowed):
            validate_project_path(bad)


def test_rejects_drive_root(tmp_path):
    with pytest.raises(PathNotAllowed):
        validate_project_path(tmp_path.anchor)


def test_rejects_system_folder():
    system = _system_folder()
    with pytest.raises(PathNotAllowed):
        validate_project_path(system)
    sneaky = system + os.sep + ".." + os.sep + os.path.basename(system)
    with pytest.raises(PathNotAllowed):
        validate_project_path(sneaky)


def test_rejects_home_folder_itself():
    with pytest.raises(PathNotAllowed):
        validate_project_path(str(Path.home()))


def test_rejects_symlink(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("This computer does not allow creating symlinks")
    with pytest.raises(PathNotAllowed):
        validate_project_path(str(link))


def _snapshot(folder):
    state = {}
    for path in sorted(folder.rglob("*")):
        key = str(path.relative_to(folder))
        state[key] = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "dir"
    return state


def test_scan_does_not_modify_source(sample_project):
    before = _snapshot(sample_project)
    run_bandit(str(sample_project))
    assert _snapshot(sample_project) == before