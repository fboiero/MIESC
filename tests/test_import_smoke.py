"""Smoke test: every miesc module must import in a base install.

Modules needing an optional extra (torch, z3, websockets, ...) must raise a
clear ImportError only on use, not at import time. Known exceptions are
listed in ALLOWLIST, each with a one-line reason.

All imports run in a single child interpreter so they cannot pollute
sys.modules of the pytest process (other tests patch optional deps and
import modules fresh).
"""

import json
import subprocess
import sys

import pytest

# module name -> reason it is allowed to fail on import
ALLOWLIST = {
    "miesc.agents.slither_protocol_agent": "imports nonexistent miesc.slither_tool (pre-existing broken module)",
}

_CHILD = r"""
import importlib, json, logging, pkgutil, warnings
import miesc
logging.disable(logging.CRITICAL)
warnings.simplefilter("ignore")
walk_errors = []
names = [m.name for m in pkgutil.walk_packages(
    miesc.__path__, "miesc.", onerror=lambda n: walk_errors.append(n))]
failures = {}
for name in names:
    try:
        importlib.import_module(name)
    except Exception as exc:
        failures[name] = type(exc).__name__ + ": " + str(exc)[:300]
print("\n@@RESULT@@" + json.dumps(
    {"names": names, "failures": failures, "walk_errors": walk_errors}))
"""


@pytest.fixture(scope="module")
def result():
    proc = subprocess.run(
        [sys.executable, "-c", _CHILD],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert "@@RESULT@@" in proc.stdout, f"child failed: {proc.stderr[-2000:]}"
    return json.loads(proc.stdout.split("@@RESULT@@", 1)[1])


def test_module_discovery_found_modules(result):
    assert len(result["names"]) > 50
    assert result["walk_errors"] == [], f"discovery failed: {result['walk_errors']}"


def test_no_unexpected_import_failures(result):
    unexpected = {n: e for n, e in result["failures"].items() if n not in ALLOWLIST}
    assert unexpected == {}, "modules failed to import:\n" + "\n".join(
        f"  {n}: {e}" for n, e in sorted(unexpected.items())
    )


def test_allowlist_entries_are_valid(result):
    for name, reason in ALLOWLIST.items():
        assert name in result["names"], f"stale allowlist entry: {name}"
        assert name in result["failures"], f"allowlist entry now imports: {name}"
        assert reason.strip() and "\n" not in reason
