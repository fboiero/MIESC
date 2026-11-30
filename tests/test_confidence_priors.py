"""Tests for data-fitted confidence priors (miesc/data/confidence/priors.json)."""

import json
from importlib import resources
from pathlib import Path

import miesc.core.confidence as conf
from miesc.core.confidence_priors import (
    detector_key,
    fitted_prior,
    load_fitted_priors,
    normalize_tool,
)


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


def test_priors_declared_in_package_data():
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    assert "data/confidence/*.json" in pyproject.read_text()
