"""Hermetic unit tests for the solcmc, smtchecker and radar adapters.

Every subprocess call and tool lookup is replaced by a fake; no external tool,
Docker daemon or network is required.
"""

import json
import subprocess
from types import SimpleNamespace

import pytest

from miesc.adapters import radar_adapter, smtchecker_adapter, solcmc_adapter
from miesc.adapters.radar_adapter import RadarAdapter
from miesc.adapters.smtchecker_adapter import SMTCheckerAdapter
from miesc.adapters.solcmc_adapter import SolCMCAdapter
from miesc.core.tool_protocol import ToolStatus


def completed(returncode=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def raiser(exc):
    def _run(*args, **kwargs):
        raise exc

    return _run


@pytest.fixture
def contract(tmp_path):
    path = tmp_path / "A.sol"
    path.write_text(
        "pragma solidity ^0.8.20;\n"
        "contract A {\n"
        "  uint x;\n"
        "  function f(uint a, uint b) public { assert(a > 0); x = a / b; }\n"
        "  function g() public { unchecked { x = x + 1; } }\n"
        "}\n"
    )
    return path


# ----------------------------------------------------------------- solcmc

CMC_OUTPUT = """Warning: CHC: Assertion violation happens here.
 --> A.sol:4:24:
  |
Counterexample:
  a = 0
  b = 1

Warning: CHC: Overflow happens here.
 --> A.sol:5:10:
"""


class TestSolCMC:
    @pytest.fixture
    def adapter(self, monkeypatch):
        a = SolCMCAdapter()
        monkeypatch.setattr(a, "_find_working_solc", lambda: "/fake/solc")
        a._solc_path = "/fake/solc"
        a._solc_version = "0.8.25"
        return a

    def test_metadata(self):
        meta = SolCMCAdapter().get_metadata()
        assert meta.name == "solcmc"
        assert meta.requires_api_key is False
        assert meta.is_optional is True

    def test_not_installed(self, monkeypatch):
        a = SolCMCAdapter()
        monkeypatch.setattr(a, "_find_working_solc", lambda: None)
        assert a.is_available() == ToolStatus.NOT_INSTALLED

    def test_available(self, adapter):
        assert adapter.is_available() == ToolStatus.AVAILABLE

    def test_find_working_solc_none_on_empty_path(self, monkeypatch, tmp_path):
        monkeypatch.setenv("PATH", str(tmp_path))
        monkeypatch.setattr(solcmc_adapter.Path, "exists", lambda self: False)
        assert SolCMCAdapter()._find_working_solc() is None

    def test_read_solc_version(self, monkeypatch):
        a = SolCMCAdapter()
        monkeypatch.setattr(
            solcmc_adapter.subprocess, "run", lambda *a, **k: completed(0, "Version: 0.8.25+x")
        )
        assert a._read_solc_version("/fake/solc") == "0.8.25"
        monkeypatch.setattr(solcmc_adapter.subprocess, "run", lambda *a, **k: completed(0, "?"))
        assert a._read_solc_version("/fake/solc") is None
        monkeypatch.setattr(solcmc_adapter.subprocess, "run", raiser(OSError("x")))
        assert a._read_solc_version("/fake/solc") is None

    def test_parse_output(self, adapter):
        raw = adapter._parse_solc_output(CMC_OUTPUT, "/c/A.sol")
        assert [r["target"] for r in raw] == ["assert", "overflow"]
        assert raw[0]["line"] == 4
        assert "a = 0" in raw[0]["counterexample"]
        assert "counterexample" not in raw[1]

    def test_normalize_findings(self, adapter):
        out = adapter.normalize_findings(
            [
                {"target": "divByZero", "file": "A.sol", "line": 7},
                {"target": "unknown"},
                "junk",
            ]
        )
        assert len(out) == 2
        assert out[0]["type"] == "solcmc_divByZero"
        assert out[0]["severity"] == "Medium"
        assert out[0]["id"].startswith("CMC-")
        assert out[1]["severity"] == "High"  # falls back to the assert config
        assert adapter.normalize_findings(None) == []

    def test_analyze_success(self, adapter, contract, monkeypatch):
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            return completed(0, "", CMC_OUTPUT)

        monkeypatch.setattr(solcmc_adapter.subprocess, "run", fake_run)
        result = adapter.analyze(str(contract), timeout=5)
        assert result["status"] == "success"
        assert result["metadata"]["mode"] == "chc_engine"
        assert len(result["findings"]) == 2
        assert seen["cmd"][0] == "/fake/solc"
        assert "5000" in seen["cmd"]

    def test_analyze_timeout(self, adapter, contract, monkeypatch):
        monkeypatch.setattr(
            solcmc_adapter.subprocess, "run", raiser(subprocess.TimeoutExpired("solc", 1))
        )
        result = adapter.analyze(str(contract), timeout=1)
        assert result["status"] == "error"
        assert "timeout" in result["error"]
        assert result["findings"] == []

    def test_analyze_unexpected_error_uses_fallback(self, adapter, contract, monkeypatch):
        monkeypatch.setattr(solcmc_adapter.subprocess, "run", raiser(RuntimeError("boom")))
        result = adapter.analyze(str(contract))
        assert result["metadata"]["mode"] == "fallback_analysis"

    def test_analyze_missing_tool_uses_fallback(self, contract, monkeypatch):
        a = SolCMCAdapter()
        monkeypatch.setattr(a, "_find_working_solc", lambda: None)
        result = a.analyze(str(contract))
        assert result["status"] == "success"
        assert result["version"] == "fallback"
        assert result["metadata"]["solc_available"] is False
        targets = {f["type"] for f in result["findings"]}
        assert {"solcmc_assert", "solcmc_overflow", "solcmc_divByZero"} <= targets

    def test_fallback_unreadable_file(self, tmp_path, monkeypatch):
        a = SolCMCAdapter()
        monkeypatch.setattr(a, "_find_working_solc", lambda: None)
        result = a.analyze(str(tmp_path / "missing.sol"))
        assert result["status"] == "error"
        assert result["error"]


# ------------------------------------------------------------- smtchecker

SMT_OUTPUT = """A.sol:4:24: Warning: CHC: Assertion violation happens here.
A.sol:5:10: Error: Overflow in addition
Warning: Division by zero might happen
"""


class TestSMTChecker:
    @pytest.fixture
    def adapter(self, monkeypatch):
        monkeypatch.setattr(SMTCheckerAdapter, "_find_solc_binary", lambda self: "/fake/solc")
        return SMTCheckerAdapter()

    def test_metadata(self, adapter):
        meta = adapter.get_metadata()
        assert meta.name == "smtchecker"
        assert meta.requires_api_key is False
        assert "division_by_zero" in meta.capabilities[0].detection_types

    def test_not_installed(self, monkeypatch):
        monkeypatch.setattr(SMTCheckerAdapter, "_find_solc_binary", lambda self: None)
        assert SMTCheckerAdapter().is_available() == ToolStatus.NOT_INSTALLED

    def test_is_available_variants(self, adapter, monkeypatch):
        run = lambda fn: monkeypatch.setattr(smtchecker_adapter.subprocess, "run", fn)  # noqa: E731
        run(lambda *a, **k: completed(0, "Version: 0.8.25"))
        assert adapter.is_available() == ToolStatus.AVAILABLE
        run(lambda *a, **k: completed(1))
        assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR
        run(raiser(subprocess.TimeoutExpired("solc", 5)))
        assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR
        run(raiser(FileNotFoundError("solc")))
        assert adapter.is_available() == ToolStatus.NOT_INSTALLED
        run(raiser(RuntimeError("boom")))
        assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR

    def test_find_solc_binary_none_when_nothing_exists(self, monkeypatch):
        monkeypatch.setattr(smtchecker_adapter.shutil, "which", lambda name: None)
        monkeypatch.setattr(smtchecker_adapter.os.path, "exists", lambda p: False)
        assert SMTCheckerAdapter()._solc_cmd is None

    def test_can_analyze_and_config(self, adapter):
        assert adapter.can_analyze("x/A.sol") is True
        assert adapter.can_analyze("x/a.rs") is False
        assert adapter.get_default_config()["timeout"] == 300

    def test_parse_output(self, adapter):
        findings = adapter._parse_smtchecker_output(SMT_OUTPUT, "/c/A.sol")
        assert len(findings) == 3
        assert findings[0]["category"] == "assertion_violation"
        assert findings[0]["severity"] == "MEDIUM"
        assert findings[0]["location"] == {"file": "A.sol", "line": 4, "column": 24}
        assert findings[1]["severity"] == "HIGH"
        assert findings[1]["category"] == "arithmetic_overflow"
        assert findings[2]["category"] == "division_by_zero"
        assert findings[2]["location"] == {"file": "/c/A.sol"}

    def test_parse_clean_output_reports_verified(self, adapter):
        findings = adapter._parse_smtchecker_output("", "/c/A.sol")
        assert len(findings) == 1
        assert findings[0]["id"] == "smtchecker-verified"
        assert findings[0]["severity"] == "INFO"

    def test_categorize_and_confidence(self, adapter):
        assert adapter._categorize_warning("Underflow here") == "arithmetic_underflow"
        assert adapter._categorize_warning("Out of bounds access") == "out_of_bounds"
        assert adapter._categorize_warning("Insufficient funds") == "insufficient_funds"
        assert adapter._categorize_warning("Unreachable code") == "unreachable_code"
        assert adapter._categorize_warning("Trivial condition") == "trivial_condition"
        assert adapter._categorize_warning("other") == "smt_checker_warning"
        assert adapter._estimate_confidence("x", "Proved safe") == 0.95
        assert adapter._estimate_confidence("division_by_zero", "m") == 0.90
        assert adapter._estimate_confidence("out_of_bounds", "m") == 0.85
        assert adapter._estimate_confidence("unreachable_code", "m") == 0.75
        assert adapter._estimate_confidence("zzz", "m") == 0.80
        assert "SMTChecker warning" in adapter._get_recommendation("zzz")

    def test_normalize_findings(self, adapter):
        assert adapter.normalize_findings({"findings": [1]}) == [1]
        assert adapter.normalize_findings("nope") == []

    def test_analyze_missing_tool(self, monkeypatch, contract):
        monkeypatch.setattr(SMTCheckerAdapter, "_find_solc_binary", lambda self: None)
        result = SMTCheckerAdapter().analyze(str(contract))
        assert result["status"] == "error"
        assert result["findings"] == []
        assert "not available" in result["error"]

    def test_analyze_success(self, adapter, contract, monkeypatch):
        monkeypatch.setattr(adapter, "is_available", lambda: ToolStatus.AVAILABLE)
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            return completed(0, "", SMT_OUTPUT)

        monkeypatch.setattr(smtchecker_adapter.subprocess, "run", fake_run)
        result = adapter.analyze(str(contract), engine="chc", timeout=9)
        assert result["status"] == "success"
        assert len(result["findings"]) == 3
        assert result["metadata"]["engine"] == "chc"
        assert seen["cmd"][:3] == ["/fake/solc", "--model-checker-engine", "chc"]

    def test_analyze_timeout(self, adapter, contract, monkeypatch):
        monkeypatch.setattr(adapter, "is_available", lambda: ToolStatus.AVAILABLE)
        monkeypatch.setattr(
            smtchecker_adapter.subprocess, "run", raiser(subprocess.TimeoutExpired("solc", 3))
        )
        result = adapter.analyze(str(contract), timeout=3)
        assert result["status"] == "timeout"
        assert "3s" in result["error"]

    def test_analyze_unexpected_error(self, adapter, contract, monkeypatch):
        monkeypatch.setattr(adapter, "is_available", lambda: ToolStatus.AVAILABLE)
        monkeypatch.setattr(smtchecker_adapter.subprocess, "run", raiser(RuntimeError("boom")))
        result = adapter.analyze(str(contract))
        assert result["status"] == "error"
        assert result["error"] == "boom"


# ------------------------------------------------------------------ radar

RADAR_JSON = [
    {
        "name": "Missing Signer Check",
        "description": "no signer",
        "severity": "High",
        "certainty": "high",
        "locations": ["src/lib.rs:12:5-20", "src/other.rs:3:1-9"],
    },
    {
        "name": "Some Custom Template",
        "severity": "Low",
        "certainty": "bogus",
        "locations": ["weird-location"],
    },
    "junk",
]


class TestRadar:
    @pytest.fixture
    def adapter(self, monkeypatch, tmp_path):
        monkeypatch.delenv("RADAR_BIN", raising=False)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "nohome"))
        monkeypatch.setattr(radar_adapter.shutil, "which", lambda name: None)
        return RadarAdapter()

    @pytest.fixture
    def binary(self, tmp_path, monkeypatch, adapter):
        path = tmp_path / "radar"
        path.write_text("#!/bin/sh\n")
        path.chmod(0o755)
        monkeypatch.setenv("RADAR_BIN", str(path))
        return str(path)

    @pytest.fixture
    def project(self, tmp_path):
        d = tmp_path / "prog"
        d.mkdir()
        (d / "lib.rs").write_text("fn main() {}\n")
        return d

    def test_metadata(self, adapter):
        meta = adapter.get_metadata()
        assert meta.name == "radar"
        assert meta.requires_api_key is False
        assert "missing_signer" in meta.capabilities[0].detection_types

    def test_not_installed(self, adapter):
        assert adapter.is_available() == ToolStatus.NOT_INSTALLED

    def test_docker_missing_is_config_error(self, adapter, binary, monkeypatch):
        monkeypatch.setattr(radar_adapter.shutil, "which", lambda name: None)
        assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR

    def test_docker_info_outcomes(self, adapter, binary, monkeypatch):
        monkeypatch.setattr(radar_adapter.shutil, "which", lambda name: "/fake/docker")
        monkeypatch.setattr(radar_adapter.subprocess, "run", lambda *a, **k: completed(0))
        assert adapter.is_available() == ToolStatus.AVAILABLE
        monkeypatch.setattr(radar_adapter.subprocess, "run", lambda *a, **k: completed(1))
        assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR
        monkeypatch.setattr(
            radar_adapter.subprocess, "run", raiser(subprocess.TimeoutExpired("docker", 15))
        )
        assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR

    def test_parse_location(self, adapter):
        assert adapter.parse_location("src/lib.rs:12:5-20") == ("src/lib.rs", 12)
        assert adapter.parse_location("src/lib.rs:7:1:9") == ("src/lib.rs", 7)
        assert adapter.parse_location("weird") == ("weird", 0)

    def test_normalize_findings(self, adapter, project):
        out = adapter.normalize_findings(RADAR_JSON, scan_root=str(project))
        assert len(out) == 3
        assert out[0]["solana_class"] == "missing_signer"
        assert out[0]["confidence"] == 0.9
        assert out[0]["location"]["line"] == 12
        assert out[0]["location"]["file"] == str(project / "src/lib.rs")
        assert out[2]["solana_class"] == "some_custom_template"
        assert out[2]["confidence"] == 0.55
        assert out[2]["chain"] == "solana"
        assert adapter.normalize_findings("nope") == []

    def test_parse_run_errors(self, adapter, tmp_path):
        out = tmp_path / "o.json"
        r = adapter.parse_run(2, out, "", "docker exploded\nline2", "/x")
        assert r["status"] == "error" and "exited 2" in r["error"]
        r = adapter.parse_run(0, out, "", "", "/x")
        assert "no output file" in r["error"]
        out.write_text("{not json")
        r = adapter.parse_run(0, out, "", "", "/x")
        assert "not valid JSON" in r["error"]
        out.write_text("{}")
        r = adapter.parse_run(0, out, "", "", "/x")
        assert "not a JSON array" in r["error"]

    def test_parse_run_clean_and_findings(self, adapter, tmp_path):
        out = tmp_path / "o.json"
        out.write_text("[]")
        r = adapter.parse_run(0, out, "", "", "/x")
        assert r["status"] == "success" and r["findings"] == []
        out.write_text(json.dumps(RADAR_JSON))
        r = adapter.parse_run(1, out, "", "", "/x")
        assert r["status"] == "success"
        assert r["metadata"]["templates_matched"] == 3

    def test_analyze_missing_path(self, adapter, tmp_path):
        r = adapter.analyze(str(tmp_path / "nope"))
        assert r["status"] == "error" and "does not exist" in r["error"]

    def test_analyze_missing_tool(self, adapter, project):
        r = adapter.analyze(str(project))
        assert r["status"] == "error"
        assert r["metadata"]["reason"] == "not_installed"

    def test_analyze_no_docker(self, adapter, binary, project, monkeypatch):
        monkeypatch.setattr(RadarAdapter, "_docker_running", staticmethod(lambda: False))
        r = adapter.analyze(str(project))
        assert r["metadata"]["reason"] == "docker_unavailable"

    def test_analyze_success(self, adapter, binary, project, monkeypatch):
        monkeypatch.setattr(RadarAdapter, "_docker_running", staticmethod(lambda: True))

        def fake_run(cmd, **kwargs):
            out = cmd[cmd.index("-o") + 1]
            with open(out, "w") as fh:
                json.dump(RADAR_JSON, fh)
            return completed(0)

        monkeypatch.setattr(radar_adapter.subprocess, "run", fake_run)
        r = adapter.analyze(str(project))
        assert r["status"] == "success"
        assert len(r["findings"]) == 3
        assert "execution_time" in r

    def test_analyze_timeout(self, adapter, binary, project, monkeypatch):
        monkeypatch.setattr(RadarAdapter, "_docker_running", staticmethod(lambda: True))
        monkeypatch.setattr(
            radar_adapter.subprocess, "run", raiser(subprocess.TimeoutExpired("radar", 2))
        )
        r = adapter.analyze(str(project), timeout=2)
        assert r["status"] == "error"
        assert "timed out after 2s" in r["error"]

    def test_analyze_oserror(self, adapter, binary, project, monkeypatch):
        monkeypatch.setattr(RadarAdapter, "_docker_running", staticmethod(lambda: True))
        monkeypatch.setattr(radar_adapter.subprocess, "run", raiser(OSError("nope")))
        r = adapter.analyze(str(project))
        assert "could not be executed" in r["error"]

    def test_default_config(self, adapter):
        assert adapter.get_default_config() == {"timeout": 600}
