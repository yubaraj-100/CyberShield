"""Phase 2 environment check. Safe to delete after Phase 2."""
import sys
from importlib.metadata import PackageNotFoundError, version

print("Python:", sys.version.split()[0])
print("Inside a virtual environment:", sys.prefix != sys.base_prefix)

for package in ["flask", "flask-wtf", "bandit", "detect-secrets", "pip-audit", "pytest"]:
    try:
        print(f"{package}: {version(package)}")
    except PackageNotFoundError:
        print(f"{package}: NOT INSTALLED")