import pytest

import db


@pytest.fixture(autouse=True)
def isolated_database(tmp_path_factory, monkeypatch):
    """Every test gets a brand-new database file; the real one is never touched."""
    db_dir = tmp_path_factory.mktemp("db")
    monkeypatch.setattr(db, "DB_PATH", db_dir / "test.db")
    db.init_db()
    yield


@pytest.fixture
def sample_project(tmp_path):
    """A tiny, deliberately insecure project, plus a .venv folder that must be ignored."""
    project = tmp_path / "sample_project"
    project.mkdir()
    (project / "bad.py").write_text(
        "result = eval('1 + 1')\n", encoding="utf-8"
    )
    ignored = project / ".venv" / "lib"
    ignored.mkdir(parents=True)
    (ignored / "ignored_bad.py").write_text(
        "result = eval('2 + 2')\n", encoding="utf-8"
    )
    return project