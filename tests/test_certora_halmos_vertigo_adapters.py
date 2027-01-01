"""Hermetic unit tests for the certora, halmos and vertigo adapters.

Every subprocess call is replaced by a fake; no external tool is required.
"""

import json
import subprocess
from types import SimpleNamespace

import pytest

from miesc.adapters import certora_adapter, halmos_adapter, vertigo_adapter
from miesc.adapters.certora_adapter import CertoraAdapter
from miesc.adapters.halmos_adapter import HalmosAdapter
from miesc.adapters.vertigo_adapter import VertigoAdapter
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
    path.write_text("pragma solidity ^0.8.20;\ncontract A { uint x; }\n")
    return path


# ---------------------------------------------------------------- certora


class TestCertora:
    @pytest.fixture
    def adapter(self, monkeypatch):
        a = CertoraAdapter()
        monkeypatch.setattr(a, "_certora_cmd", lambda: "/fake/certoraRun")
        monkeypatch.setattr(a, "_certora_env", lambda: {"CERTORAKEY": "k"})
        return a

    def patch_run(self, monkeypatch, fn):
        monkeypatch.setattr(certora_adapter.subprocess, "run", fn)

    def test_metadata(self):
        meta = CertoraAdapter().get_metadata()
        assert meta.name == "certora"
        assert meta.requires_api_key is True
        assert meta.is_optional is True

    def test_not_installed_when_no_command(self, monkeypatch):
        a = CertoraAdapter()
        monkeypatch.setattr(a, "_certora_cmd", lambda: None)
        assert a.is_available() == ToolStatus.NOT_INSTALLED

    def test_available(self, adapter, monkeypatch):
        self.patch_run(monkeypatch, lambda *a, **k: completed(0, "1.0"))
        assert adapter.is_available() == ToolStatus.AVAILABLE

    def test_missing_api_key_is_config_error(self, adapter, monkeypatch):
        monkeypatch.setattr(adapter, "_certora_env", lambda: {})
        self.patch_run(monkeypatch, lambda *a, **k: completed(0))
        assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR

    def test_nonzero_version_is_config_error(self, adapter, monkeypatch):
        self.patch_run(monkeypatch, lambda *a, **k: completed(2, stderr="bad"))
        assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR

    def test_version_timeout_and_errors(self, adapter, monkeypatch):
        self.patch_run(monkeypatch, raiser(subprocess.TimeoutExpired("c", 10)))
        assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR
        self.patch_run(monkeypatch, raiser(FileNotFoundError("c")))
        assert adapter.is_available() == ToolStatus.NOT_INSTALLED
        self.patch_run(monkeypatch, raiser(RuntimeError("boom")))
        assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR

    def test_analyze_unavailable(self, monkeypatch, contract):
        a = CertoraAdapter()
        monkeypatch.setattr(a, "_certora_cmd", lambda: None)
        result = a.analyze(str(contract))
        assert result["status"] == "error"
        assert result["findings"] == []
        assert "not available" in result["error"]

    def test_analyze_without_spec_skips(self, adapter, monkeypatch, contract):
        self.patch_run(monkeypatch, lambda *a, **k: completed(0))
        result = adapter.analyze(str(contract))
        assert result["status"] == "success"
        assert result["findings"] == []
        assert "No CVL spec" in result["metadata"]["note"]

    def test_analyze_parses_violations(self, adapter, monkeypatch, contract, tmp_path):
        spec = tmp_path / "A.spec"
        spec.write_text("rule r {}")
        out = (
            "rule balanceOk violated\n"
            "counterexample found\n"
            "x = 1\n"
            "invariant totalSupply failed\n"
        )
        self.patch_run(
            monkeypatch,
            lambda cmd, **k: completed(0) if "--version" in cmd else completed(1, out, ""),
        )
        result = adapter.analyze(str(contract))
        assert result["status"] == "success"
        assert result["metadata"]["spec_file"] == str(spec)
        cats = [f["category"] for f in result["findings"]]
        assert cats == ["rule_violation", "invariant_violation"]
        assert result["findings"][0]["location"]["rule"] == "balanceOk"
        assert result["findings"][0]["severity"] == "CRITICAL"
        assert "x = 1" in result["findings"][0]["description"]

    def test_analyze_verified_success(self, adapter, monkeypatch, contract):
        self.patch_run(
            monkeypatch,
            lambda cmd, **k: (
                completed(0) if "--version" in cmd else completed(0, "3 rules verified")
            ),
        )
        result = adapter.analyze(str(contract), spec_file="S.spec")
        assert len(result["findings"]) == 1
        assert result["findings"][0]["category"] == "verification_success"
        assert "3 rules" in result["findings"][0]["title"]

    def test_parse_incomplete(self, adapter):
        findings = adapter._parse_certora_output("prover timeout hit", "A.sol", "S.spec")
        assert findings[0]["category"] == "verification_incomplete"
        assert findings[0]["severity"] == "LOW"

    def test_analyze_timeout(self, adapter, monkeypatch, contract):
        def run(cmd, **kw):
            if "--version" in cmd:
                return completed(0)
            raise subprocess.TimeoutExpired(cmd, 1)

        self.patch_run(monkeypatch, run)
        result = adapter.analyze(str(contract), spec_file="S.spec", timeout=1)
        assert result["status"] == "timeout"
        assert "1s" in result["error"]

    def test_analyze_generic_error(self, adapter, monkeypatch, contract):
        def run(cmd, **kw):
            if "--version" in cmd:
                return completed(0)
            raise RuntimeError("kaput")

        self.patch_run(monkeypatch, run)
        result = adapter.analyze(str(contract), spec_file="S.spec")
        assert result["status"] == "error"
        assert result["error"] == "kaput"

    def test_helpers(self, tmp_path):
        a = CertoraAdapter()
        assert a.can_analyze("x.sol") is True
        assert a.can_analyze("x.py") is False
        assert a.normalize_findings({"findings": [1]}) == [1]
        assert a.normalize_findings("nope") == []
        assert a.get_default_config()["timeout"] == 900

    def test_find_spec_file(self, tmp_path):
        (tmp_path / "A.cvl").write_text("")
        assert CertoraAdapter()._find_spec_file(str(tmp_path / "A.sol")) == str(tmp_path / "A.cvl")
        assert CertoraAdapter()._find_spec_file(str(tmp_path / "B.sol")) is None


# ----------------------------------------------------------------- halmos


class TestHalmos:
    def patch_run(self, monkeypatch, fn):
        monkeypatch.setattr(halmos_adapter.subprocess, "run", fn)

    @pytest.fixture
    def available(self, monkeypatch):
        monkeypatch.setattr(HalmosAdapter, "is_available", lambda self: ToolStatus.AVAILABLE)

    def test_metadata(self):
        meta = HalmosAdapter().get_metadata()
        assert meta.name == "halmos"
        assert meta.requires_api_key is False

    def test_is_available_paths(self, monkeypatch):
        a = HalmosAdapter()
        self.patch_run(monkeypatch, lambda *x, **k: completed(0, "0.2"))
        assert a.is_available() == ToolStatus.AVAILABLE
        self.patch_run(monkeypatch, lambda *x, **k: completed(1, stderr="e"))
        assert a.is_available() == ToolStatus.CONFIGURATION_ERROR
        self.patch_run(monkeypatch, raiser(FileNotFoundError("halmos")))
        assert a.is_available() == ToolStatus.NOT_INSTALLED
        self.patch_run(monkeypatch, raiser(subprocess.TimeoutExpired("halmos", 5)))
        assert a.is_available() == ToolStatus.CONFIGURATION_ERROR
        self.patch_run(monkeypatch, raiser(RuntimeError("x")))
        assert a.is_available() == ToolStatus.CONFIGURATION_ERROR

    def test_analyze_tool_missing(self, monkeypatch, contract):
        self.patch_run(monkeypatch, raiser(FileNotFoundError("halmos")))
        result = HalmosAdapter().analyze(str(contract))
        assert result["status"] == "error"
        assert result["findings"] == []
        assert "pip install halmos" in result["error"]

    def test_analyze_no_test_file_skips(self, available, contract):
        result = HalmosAdapter().analyze(str(contract))
        assert result["status"] == "success"
        assert result["findings"] == []
        assert "No test file" in result["metadata"]["note"]

    def test_analyze_parses_failure(self, available, monkeypatch, contract, tmp_path):
        (tmp_path / "A.t.sol").write_text("")
        out = "[FAIL] testTransfer(uint256)\nCounterexample: x=1\n"
        self.patch_run(monkeypatch, lambda *a, **k: completed(1, out, ""))
        result = HalmosAdapter().analyze(str(contract))
        assert result["status"] == "success"
        findings = result["findings"]
        assert findings[0]["category"] == "property_violation"
        assert "testTransfer" in findings[0]["title"]
        assert findings[0]["severity"] == "HIGH"
        assert result["metadata"]["test_file"] == str(tmp_path / "A.t.sol")

    def test_analyze_pass(self, available, monkeypatch, contract):
        self.patch_run(monkeypatch, lambda *a, **k: completed(0, "[PASS] testOk()", ""))
        result = HalmosAdapter().analyze(str(contract), test_file="T.t.sol")
        assert [f["category"] for f in result["findings"]] == ["verification_success"]

    def test_parse_assertion_and_revert(self):
        out = "assertion failed here\nunexpected revert in call\n"
        findings = HalmosAdapter()._parse_halmos_output(out, "A.sol", "A.t.sol")
        assert [f["category"] for f in findings] == ["assertion_violation", "revert_condition"]

    def test_analyze_timeout(self, available, monkeypatch, contract):
        self.patch_run(monkeypatch, raiser(subprocess.TimeoutExpired("halmos", 2)))
        result = HalmosAdapter().analyze(str(contract), test_file="T.t.sol", timeout=2)
        assert result["status"] == "timeout"
        assert "2s" in result["error"]

    def test_analyze_generic_error(self, available, monkeypatch, contract):
        self.patch_run(monkeypatch, raiser(RuntimeError("kaput")))
        result = HalmosAdapter().analyze(str(contract), test_file="T.t.sol")
        assert result["status"] == "error"
        assert result["error"] == "kaput"

    def test_llm_enhance_opt_in(self, available, monkeypatch, contract):
        self.patch_run(monkeypatch, lambda *a, **k: completed(1, "FAIL testX", ""))
        calls = []

        def fake(findings, contract_code, adapter_name):
            calls.append(adapter_name)
            return findings

        monkeypatch.setattr(halmos_adapter, "enhance_findings_with_llm", fake)
        HalmosAdapter().analyze(str(contract), test_file="T.t.sol")
        assert calls == []
        HalmosAdapter().analyze(str(contract), test_file="T.t.sol", llm_enhance=True)
        assert calls == ["halmos"]

    def test_helpers(self):
        a = HalmosAdapter()
        assert a.can_analyze("a.sol") and not a.can_analyze("a.txt")
        assert a.normalize_findings({"findings": [1]}) == [1]
        assert a.normalize_findings(None) == []
        assert a.get_default_config()["depth"] == 64


# ---------------------------------------------------------------- vertigo


class TestVertigo:
    @pytest.fixture
    def adapter(self, monkeypatch):
        monkeypatch.setattr(VertigoAdapter, "_find_vertigo", lambda self: "/fake/vertigo")
        return VertigoAdapter()

    def patch_run(self, monkeypatch, fn):
        monkeypatch.setattr(vertigo_adapter.subprocess, "run", fn)

    def test_metadata(self, adapter):
        meta = adapter.get_metadata()
        assert meta.name == "vertigo"
        assert meta.is_optional is True

    def test_not_installed_without_vertigo(self, monkeypatch):
        monkeypatch.setattr(VertigoAdapter, "_find_vertigo", lambda self: "")
        assert VertigoAdapter().is_available() == ToolStatus.NOT_INSTALLED

    def test_is_available_paths(self, adapter, monkeypatch):
        self.patch_run(monkeypatch, lambda *a, **k: completed(0, "forge 1"))
        assert adapter.is_available() == ToolStatus.AVAILABLE
        self.patch_run(monkeypatch, lambda *a, **k: completed(1))
        assert adapter.is_available() == ToolStatus.NOT_INSTALLED
        self.patch_run(monkeypatch, raiser(FileNotFoundError("forge")))
        assert adapter.is_available() == ToolStatus.NOT_INSTALLED
        self.patch_run(monkeypatch, raiser(RuntimeError("x")))
        assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR

    RAW = {
        "total_mutants": 4,
        "killed_mutants": 3,
        "survived_mutants": 1,
        "survived_mutants_details": [
            {
                "mutation_type": "require_removal",
                "file": "A.sol",
                "line": 7,
                "original_code": "require(x)",
                "mutated_code": "",
            }
        ],
    }

    def test_analyze_parses_json_output_file(self, adapter, monkeypatch, contract, tmp_path):
        out_dir = tmp_path / "out"

        def run(cmd, **kw):
            (out_dir / "vertigo_results.json").write_text(json.dumps(self.RAW))
            return completed(1)

        self.patch_run(monkeypatch, run)
        result = adapter.analyze(str(contract), output_dir=str(out_dir))
        assert result["status"] == "success"
        assert result["metadata"]["mutation_score"] == 75.0
        assert result["metadata"]["test_quality"] == "Good"
        assert len(result["findings"]) == 1
        assert result["findings"][0]["severity"] == "High"
        assert result["findings"][0]["location"]["line"] == 7

    def test_analyze_parses_stdout_json(self, adapter, monkeypatch, contract, tmp_path):
        self.patch_run(monkeypatch, lambda *a, **k: completed(0, json.dumps(self.RAW)))
        result = adapter.analyze(str(contract), output_dir=str(tmp_path / "o"))
        assert result["status"] == "success"
        assert result["metadata"]["total_mutants"] == 4

    def test_analyze_no_json_is_error(self, adapter, monkeypatch, contract, tmp_path):
        self.patch_run(monkeypatch, lambda *a, **k: completed(1, "garbage", "oops"))
        result = adapter.analyze(str(contract), output_dir=str(tmp_path / "o"))
        assert result["status"] == "error"
        assert "No JSON output" in result["error"]

    def test_analyze_unsupported_project_is_skipped(self, adapter, monkeypatch, contract, tmp_path):
        out = "Error: Could not find supported project directory"
        self.patch_run(monkeypatch, lambda *a, **k: completed(1, out))
        result = adapter.analyze(str(contract), output_dir=str(tmp_path / "o"))
        assert result["status"] == "success"
        assert result["metadata"]["skipped"] is True

    def test_analyze_timeout(self, adapter, monkeypatch, contract, tmp_path):
        self.patch_run(monkeypatch, raiser(subprocess.TimeoutExpired("vertigo", 1)))
        result = adapter.analyze(str(contract), output_dir=str(tmp_path / "o"))
        assert result["status"] == "error"
        assert "timeout" in result["error"].lower()

    def test_analyze_generic_error(self, adapter, monkeypatch, contract, tmp_path):
        self.patch_run(monkeypatch, raiser(RuntimeError("kaput")))
        result = adapter.analyze(str(contract), output_dir=str(tmp_path / "o"))
        assert result["status"] == "error"
        assert result["error"] == "kaput"

    def test_score_and_quality(self, adapter):
        assert adapter._calculate_mutation_score({}) == 0.0
        assert adapter._calculate_mutation_score({"total_mutants": 3, "killed_mutants": 1}) == 33.33
        levels = [adapter._test_quality_level(s) for s in (95, 80, 60, 30, 5)]
        assert levels == ["Excellent", "Good", "Fair", "Poor", "Critical"]

    def test_mutation_severity(self, adapter):
        assert adapter._mutation_severity("assert_removal") == "High"
        assert adapter._mutation_severity("boundary_mutation") == "Medium"
        assert adapter._mutation_severity("other") == "Low"

    def test_can_analyze(self, adapter, tmp_path):
        assert adapter.can_analyze(str(tmp_path)) is False
        (tmp_path / "foundry.toml").write_text("")
        assert adapter.can_analyze(str(tmp_path)) is True
        assert adapter.can_analyze(str(tmp_path / "A.sol")) is True
        assert adapter.can_analyze("file.txt") is False

    def test_validate_config(self, adapter):
        assert adapter.validate_config({"test_command": "forge test"}) is True
        assert adapter.validate_config({}) is False
        assert adapter.validate_config({"test_command": "x", "sample_ratio": 0}) is False
        assert adapter.validate_config({"test_command": "x", "timeout": 0}) is False
        assert adapter.get_default_config()["min_mutation_score"] == 75.0
