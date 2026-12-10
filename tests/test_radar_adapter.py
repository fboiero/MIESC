"""
Unit tests for the Radar adapter (Solana / Anchor, Experimental).

No Docker or radar binary needed: the run is exercised through
``RadarAdapter.parse_run`` with a fixture that follows Radar's JSON output
schema (see tests/fixtures/radar/README.md), plus the not-installed paths.

Author: Fernando Boiero <fboiero@frvm.utn.edu.ar>
License: AGPL-3.0
"""

from __future__ import annotations

from pathlib import Path

import pytest

from miesc.adapters.radar_adapter import RadarAdapter
from miesc.core.tool_protocol import ToolStatus

_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "radar" / "radar_output.json"
_VULN = Path(__file__).resolve().parent.parent / "examples" / "contracts" / "solana" / "vulnerable"


@pytest.fixture()
def adapter() -> RadarAdapter:
    return RadarAdapter()


def test_metadata(adapter: RadarAdapter) -> None:
    meta = adapter.get_metadata()
    assert meta.name == "radar"
    assert meta.license == "GPL-3.0"
    assert meta.is_optional is True


def test_parse_run_success(adapter: RadarAdapter) -> None:
    result = adapter.parse_run(0, _FIXTURE, "", "", "/project")
    assert result["status"] == "success"
    findings = result["findings"]
    # One finding per (template, location): 1 + 1 + 2 + 1.
    assert len(findings) == 5
    classes = [f["solana_class"] for f in findings]
    assert classes.count("bump_canonicalization") == 2
    assert "missing_signer" in classes and "arbitrary_cpi" in classes


def test_mapping_and_enrichment(adapter: RadarAdapter) -> None:
    findings = adapter.parse_run(0, _FIXTURE, "", "", "/project")["findings"]
    signer = next(f for f in findings if f["solana_class"] == "missing_signer")
    assert signer["severity"] == "Low"
    assert signer["confidence"] == 0.55  # certainty Low
    assert signer["cwe_id"] == "CWE-862"
    assert signer["location"] == {
        "file": "/project/programs/vault/src/missing_signer.rs",
        "line": 25,
        "function": "",
    }
    assert signer["chain"] == "solana"
    cpi = next(f for f in findings if f["solana_class"] == "arbitrary_cpi")
    assert cpi["confidence"] == 0.75  # certainty Medium


def test_unmapped_template_keeps_slug(adapter: RadarAdapter) -> None:
    findings = adapter.parse_run(0, _FIXTURE, "", "", "/project")["findings"]
    future = next(f for f in findings if f["message"] == "Some Future Template")
    assert future["type"] == "some-future-template"
    assert future["solana_class"] == "some_future_template"
    assert future["cwe_id"] is None
    assert future["severity"] == "High"


def test_empty_run_is_success_with_no_findings(adapter: RadarAdapter, tmp_path: Path) -> None:
    out = tmp_path / "radar.json"
    out.write_text("[]")
    result = adapter.parse_run(0, out, "", "", str(tmp_path))
    assert result["status"] == "success"
    assert result["findings"] == []


@pytest.mark.parametrize("code", [2, 101, -9])
def test_operational_error_is_error(adapter: RadarAdapter, tmp_path: Path, code: int) -> None:
    out = tmp_path / "radar.json"
    out.write_text("[]")  # even with a file, a failing exit code is an error
    result = adapter.parse_run(code, out, "", "[e] template errors", str(tmp_path))
    assert result["status"] == "error"
    assert result["findings"] == []
    assert "template errors" in result["error"]


def test_missing_output_is_error(adapter: RadarAdapter, tmp_path: Path) -> None:
    result = adapter.parse_run(0, tmp_path / "nope.json", "", "", str(tmp_path))
    assert result["status"] == "error"


def test_bad_json_is_error(adapter: RadarAdapter, tmp_path: Path) -> None:
    out = tmp_path / "radar.json"
    out.write_text("{not json")
    assert adapter.parse_run(0, out, "", "", str(tmp_path))["status"] == "error"


def test_non_list_json_is_error(adapter: RadarAdapter, tmp_path: Path) -> None:
    out = tmp_path / "radar.json"
    out.write_text('{"results": []}')
    assert adapter.parse_run(0, out, "", "", str(tmp_path))["status"] == "error"


@pytest.mark.parametrize(
    "loc,expected",
    [
        ("/a/b/lib.rs:12:4-20", ("/a/b/lib.rs", 12)),
        ("/a/b/lib.rs:12:4:20", ("/a/b/lib.rs", 12)),
        ("C:/x/lib.rs:7:1-2", ("C:/x/lib.rs", 7)),
        ("garbage", ("garbage", 0)),
    ],
)
def test_parse_location(loc: str, expected: tuple) -> None:
    assert RadarAdapter.parse_location(loc) == expected


def test_relative_locations_are_anchored_to_scan_root(
    adapter: RadarAdapter, tmp_path: Path
) -> None:
    out = tmp_path / "radar.json"
    out.write_text(
        '[{"name": "Type Cosplay", "description": "", "severity": "Low", '
        '"certainty": "Low", "locations": ["src/lib.rs:9:1-5"]}]'
    )
    finding = adapter.parse_run(0, out, "", "", str(tmp_path))["findings"][0]
    assert finding["location"]["file"] == str(tmp_path / "src" / "lib.rs")
    assert finding["solana_class"] == "type_cosplay"


def test_not_installed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("RADAR_BIN", str(tmp_path / "missing"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("PATH", str(tmp_path))
    adapter = RadarAdapter()
    assert adapter.is_available() == ToolStatus.NOT_INSTALLED
    result = adapter.analyze(str(_VULN))
    assert result["status"] == "error"
    assert result["findings"] == []
    assert result["metadata"]["reason"] == "not_installed"


def test_installed_but_no_docker(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake = tmp_path / "radar"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    monkeypatch.setenv("RADAR_BIN", str(fake))
    monkeypatch.setattr(RadarAdapter, "_docker_running", staticmethod(lambda: False))
    adapter = RadarAdapter()
    assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR
    result = adapter.analyze(str(_VULN))
    assert result["status"] == "error"
    assert result["metadata"]["reason"] == "docker_unavailable"


def test_missing_path_is_error(adapter: RadarAdapter, tmp_path: Path) -> None:
    assert adapter.analyze(str(tmp_path / "nope"))["status"] == "error"


def test_can_analyze_routes_only_solana(adapter: RadarAdapter, tmp_path: Path) -> None:
    sol = tmp_path / "a.sol"
    sol.write_text("contract A {}")
    assert adapter.can_analyze(str(_VULN)) is True
    assert adapter.can_analyze(str(sol)) is False
