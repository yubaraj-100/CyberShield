import pytest
from pathlib import Path
import sys

# Add parent directory to path so we can import scanner.py
sys.path.append(str(Path(__file__).resolve().parent.parent))

from scanner import check_tool_availability, run_bandit, run_pip_audit

def test_tool_availability():
    """Verify tool check returns a boolean."""
    result = check_tool_availability("bandit")
    assert isinstance(result, bool)

def test_run_bandit_invalid_path():
    """Test running bandit against a non-existent path handles it gracefully."""
    res = run_bandit("non_existent_target_path_12345")
    # Even if bandit is missing or runs, it shouldn't crash Python
    assert "state" in res