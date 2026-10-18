from scanner import check_tool_availability, run_bandit, run_pip_audit


def test_tool_availability():
    assert isinstance(check_tool_availability("bandit"), bool)


def test_bandit_missing_folder_fails(tmp_path):
    res = run_bandit(str(tmp_path / "does_not_exist"))
    assert res["state"] == "failed"


def test_bandit_finds_issue_in_sample_project(sample_project):
    res = run_bandit(str(sample_project))
    assert res["state"] == "succeeded"
    assert res["files_scanned"] >= 1
    assert len(res["findings"]) >= 1
    assert res["version"]
    assert all(f["verification"] == "suspected" for f in res["findings"])


def test_bandit_ignores_excluded_folders(sample_project):
    res = run_bandit(str(sample_project))
    assert all(not f["file_path"].startswith(".venv") for f in res["findings"])


def test_pip_audit_is_skipped_for_now(tmp_path):
    assert run_pip_audit(str(tmp_path))["state"] == "skipped"