import subprocess
import json
import shutil
from pathlib import Path

def check_tool_availability(tool_name):
    """Check if a security tool executable is available in the environment."""
    return shutil.which(tool_name) is not None

def run_bandit(target_path: str):
    """Runs Bandit security linter against the target path and returns JSON results."""
    if not check_tool_availability("bandit"):
        return {"state": "skipped", "message": "Bandit is not installed in the environment."}
    
    try:
        # Run bandit in JSON output mode
        result = subprocess.run(
            ["bandit", "-r", target_path, "-f", "json"],
            capture_output=True,
            text=True,
            timeout=60
        )
        # Bandit returns exit code 1 if issues are found, which is normal. 
        # Exit code 0 means no issues. Other codes might indicate errors.
        if result.returncode not in (0, 1):
            return {"state": "failed", "message": result.stderr.strip()}
        
        data = json.loads(result.stdout) if result.stdout.strip() else {"results": []}
        return {"state": "succeeded", "data": data}
    except Exception as e:
        return {"state": "failed", "message": str(e)}

def run_pip_audit(target_path: str):
    """Runs pip-audit against a requirements file in the target path if present."""
    if not check_tool_availability("pip_audit"):
        return {"state": "skipped", "message": "pip-audit is not installed in the environment."}
    
    req_file = Path(target_path) / "requirements.txt"
    if not req_file.exists():
        return {"state": "skipped", "message": "No requirements.txt found for dependency audit."}

    try:
        result = subprocess.run(
            ["pip-audit", "-r", str(req_file), "-f", "json"],
            capture_output=True,
            text=True,
            timeout=60
        )
        if result.returncode not in (0, 1):
            return {"state": "failed", "message": result.stderr.strip()}
            
        data = json.loads(result.stdout) if result.stdout.strip() else []
        return {"state": "succeeded", "data": data}
    except Exception as e:
        return {"state": "failed", "message": str(e)}