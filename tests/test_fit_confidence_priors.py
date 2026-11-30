import os
import subprocess
import sys
from pathlib import Path


def test_check_matches_committed_priors():
    root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env.pop("SOURCE_DATE_EPOCH", None)
    result = subprocess.run(
        [sys.executable, "-B", "benchmarks/fit_confidence_priors.py", "--check"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
