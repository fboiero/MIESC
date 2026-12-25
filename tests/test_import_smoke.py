"""Smoke test: every miesc module must import in a base install.

Modules needing an optional extra (torch, z3, websockets, ...) must raise a
clear ImportError only on use, not at import time. Known exceptions are
listed in ALLOWLIST, each with a one-line reason.
"""

import importlib
import pkgutil

import pytest

import miesc

# module name -> reason it is allowed to fail on import
ALLOWLIST = {
    "miesc.agents.slither_protocol_agent": "imports nonexistent miesc.slither_tool (pre-existing broken module)",
}


def _walk_failures():
    walk_errors = []
    names = [
        m.name
        for m in pkgutil.walk_packages(
            miesc.__path__, "miesc.", onerror=walk_errors.append
        )
    ]
    return names, walk_errors


MODULES, WALK_ERRORS = _walk_failures()


def test_module_discovery_found_modules():
    assert len(MODULES) > 50
    assert WALK_ERRORS == [], f"packages failed during discovery: {WALK_ERRORS}"


@pytest.mark.parametrize("name", MODULES)
def test_module_imports(name):
    try:
        importlib.import_module(name)
    except Exception as exc:  # report by module name
        if name in ALLOWLIST:
            pytest.xfail(f"{name}: {ALLOWLIST[name]}")
        pytest.fail(f"{name} failed to import: {type(exc).__name__}: {exc}")


def test_allowlist_entries_have_reasons():
    for name, reason in ALLOWLIST.items():
        assert name in MODULES, f"stale allowlist entry: {name}"
        assert reason.strip() and "\n" not in reason
