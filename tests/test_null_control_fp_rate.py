import importlib.util
import json
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent.parent / "benchmarks" / "null_control_fp_rate.py"
_spec = importlib.util.spec_from_file_location("null_control_fp_rate", _PATH)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def test_corpus_not_empty():
    assert len(mod.corpus_files()) >= 5


def test_measure_shape():
    r = mod.measure()
    assert 0 <= r["fp_rate"] <= 1
    assert r["contracts"] == len(r["rows"])
    assert r["fp_rate"] + r["precision_on_clean"] == pytest.approx(1, abs=1e-3)


def test_no_regression_vs_baseline():
    base = json.loads(mod.BASELINE.read_text())
    r = mod.measure()
    assert r["fp_rate"] <= base["fp_rate"]
    assert r["total_high_findings"] <= base["total_high_findings"]
