"""Tests for data-fitted confidence priors (miesc/data/confidence/priors.json)."""

import json
from importlib import resources
from pathlib import Path
from types import SimpleNamespace

import miesc.core.confidence as conf
from miesc.adapters.smartbugs_detector_adapter import SmartBugsDetectorAdapter
from miesc.core.confidence_priors import (
    detector_key,
    fitted_prior,
    load_fitted_priors,
    normalize_tool,
)
from miesc.detectors.smartbugs_detectors import Severity, SmartBugsFinding
from miesc.ml.fp_filter import FalsePositiveFilter


def _raw():
    text = resources.files("miesc.data.confidence").joinpath("priors.json").read_text("utf-8")
    return json.loads(text)


def test_priors_json_loads_from_package_data():
    assert resources.files("miesc.data.confidence").joinpath("priors.json").is_file()
    assert load_fitted_priors()


def test_priors_schema():
    data = _raw()
    assert data["schema_version"] == 1
    assert "smartbugs_detector" in data["tools"]
    for table in (data["tools"], data["detectors"]):
        for v in table.values():
            assert isinstance(v, float) and 0.0 <= v <= 1.0
    assert all("::" in k for k in data["detectors"])


def test_normalize_and_detector_key():
    assert normalize_tool("Smartbugs-Detector ") == "smartbugs_detector"
    assert (
        detector_key("smartbugs-detector", " Reentrancy Vulnerability")
        == "smartbugs_detector::reentrancy vulnerability"
    )


def test_fitted_prior_detector_overrides_tool():
    data = _raw()
    key = "smartbugs_detector::reentrancy vulnerability"
    assert fitted_prior("smartbugs-detector", "Reentrancy Vulnerability") == data["detectors"][key]
    assert (
        fitted_prior("smartbugs-detector", "no such check") == data["tools"]["smartbugs_detector"]
    )


def test_fitted_prior_unknown_tool_is_none():
    assert fitted_prior("slither") is None


def test_calibrator_uses_fitted_prior(monkeypatch):
    monkeypatch.setattr(conf, "fitted_prior", lambda tool, check="": 0.31)
    assert conf.ConfidenceCalibrator().calibrate(["foo"], "x").score == 0.31


def test_calibrator_falls_back_to_hand_set_when_not_fitted():
    score = conf.ConfidenceCalibrator().calibrate(["slither"], "x").score
    assert score == round(conf._TOOL_WEIGHTS["slither"], 2)


def test_calibrator_normalizes_tool_for_hand_set_prior(monkeypatch):
    monkeypatch.setattr(conf, "fitted_prior", lambda tool, check="": None)
    calibrator = conf.ConfidenceCalibrator()
    expected = conf._TOOL_WEIGHTS["smartbugs_detector"]
    assert calibrator.calibrate([" SmartBugs-Detector "]).score == expected
    assert calibrator.calibrate(["smartbugs_detector"]).score == expected


def test_annotate_confidence_uses_smartbugs_detector_prior(monkeypatch):
    adapter = SmartBugsDetectorAdapter()
    detector_finding = SmartBugsFinding(
        title="Reentrancy Vulnerability",
        description="A reported reentrancy finding",
        severity=Severity.HIGH,
        category="reentrancy",
    )
    monkeypatch.setattr(adapter.engine, "analyze", lambda source: [detector_finding])
    monkeypatch.setattr(
        FalsePositiveFilter,
        "filter_finding",
        lambda *args, **kwargs: SimpleNamespace(fp_probability=0.0),
    )
    output = adapter.analyze_source("contract Example {}")
    assert output["success"]
    (finding,) = output["findings"]
    conf.annotate_confidence(output["findings"])

    data = _raw()
    key = "smartbugs_detector::reentrancy vulnerability"
    assert finding["confidence"] == round(data["detectors"][key], 2)
    assert finding["confidence"] != round(data["tools"]["smartbugs_detector"], 2)


def test_priors_declared_in_package_data():
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    assert "data/confidence/*.json" in pyproject.read_text()


def test_detector_priors_exposes_calibrated_table():
    from miesc.core.confidence_priors import detector_priors

    assert detector_priors("smartbugs-detector") == _raw()["detectors"]
    assert detector_priors("slither") == {}


def test_per_detector_holdout_report_covers_fitted_detectors():
    root = Path(__file__).resolve().parent.parent
    report = json.loads((root / "benchmarks/results/confidence_priors_report.json").read_text())
    held = report["per_detector_holdout"]
    assert set(_raw()["detectors"]) <= set(held)
    assert all(0.0 <= d["abs_error"] <= 1.0 for d in held.values())
