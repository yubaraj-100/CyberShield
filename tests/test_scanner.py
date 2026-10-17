from scanner import check_tool_availability, run_bandit


def test_tool_availability():
    """Verify tool check returns a boolean."""
    assert isinstance(check_tool_availability("bandit"), bool)


def test_run_bandit_invalid_path():
    """Running bandit against a non-existent path must not crash Python."""
    res = run_bandit("non_existent_target_path_12345")
    assert "state" in res