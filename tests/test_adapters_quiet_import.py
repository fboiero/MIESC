"""Guard: adapter modules must not write to stdout on import or init.

Diagnostics belong in ``logging``; stdout is reserved for CLI/JSON output.
Modules are discovered dynamically. Adapter classes needing required
constructor args are skipped, as are classes whose init raises (e.g. a
missing optional dependency).
"""

import contextlib
import importlib
import inspect
import io
import pkgutil

import pytest

import miesc.adapters as adapters_pkg

# Known offenders: module name -> reason. Keep small; fix and remove entries.
KNOWN_OFFENDERS: dict = {}

MODULES = sorted(
    m.name for m in pkgutil.iter_modules(adapters_pkg.__path__) if m.name != "__init__"
)


def _xfail_if_known(name):
    if name in KNOWN_OFFENDERS:
        pytest.xfail(KNOWN_OFFENDERS[name])


def _import(name):
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            return importlib.import_module(f"miesc.adapters.{name}"), buf.getvalue()
    except Exception as exc:  # optional deps missing etc.
        pytest.skip(f"import failed: {type(exc).__name__}: {exc}")


def _can_init_without_args(cls):
    try:
        params = inspect.signature(cls).parameters.values()
    except (TypeError, ValueError):
        return False
    return not any(
        p.default is p.empty
        and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)
        for p in params
    )


def test_modules_discovered():
    assert len(MODULES) > 10


@pytest.mark.parametrize("name", MODULES)
def test_adapter_module_quiet_import(name):
    _xfail_if_known(name)
    _, out = _import(name)
    assert out == "", f"miesc.adapters.{name} wrote to stdout on import: {out!r}"


@pytest.mark.parametrize("name", MODULES)
def test_adapter_quiet_init(name, capsys):
    _xfail_if_known(name)
    mod, _ = _import(name)
    classes = [
        c
        for _, c in inspect.getmembers(mod, inspect.isclass)
        if c.__module__ == mod.__name__
        and c.__name__.endswith("Adapter")
        and _can_init_without_args(c)
    ]
    if not classes:
        pytest.skip("no zero-arg adapter class")
    capsys.readouterr()
    for cls in classes:
        try:
            cls()
        except Exception:
            continue
        out = capsys.readouterr().out
        assert out == "", f"{name}.{cls.__name__}() wrote to stdout: {out!r}"
