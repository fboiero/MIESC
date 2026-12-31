"""Unit tests for the manticore, oyente and pakala adapters.

subprocess and shutil.which are mocked, so no analysis tool needs to be installed.
"""

import json
import subprocess
from types import SimpleNamespace

import pytest

from miesc.adapters import manticore_adapter, oyente_adapter, pakala_adapter
from miesc.adapters.manticore_adapter import ManticoreAdapter
from miesc.adapters.oyente_adapter import OyenteAdapter
from miesc.adapters.pakala_adapter import PakalaAdapter
from miesc.core.tool_protocol import ToolStatus

TS_SOURCE = (
    "pragma solidity ^0.8.20;\n"
    "contract C {\n"
    "    function f() public view returns (uint) { return block.timestamp; }\n"
    "}\n"
)


@pytest.fixture
def contract(tmp_path):
    path = tmp_path / "C.sol"
    path.write_text(TS_SOURCE)
    return str(path)


def completed(stdout="", stderr="", returncode=0):
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)


def raise_timeout(*args, **kwargs):
    raise subprocess.TimeoutExpired(cmd="tool", timeout=1)


# ---------------------------------------------------------------- manticore


class TestManticore:
    def test_not_installed(self, monkeypatch):
        monkeypatch.setattr(ManticoreAdapter, "_manticore_cmd", lambda self: None)
        assert ManticoreAdapter().is_available() == ToolStatus.NOT_INSTALLED

    def test_available(self, monkeypatch):
        monkeypatch.setattr(ManticoreAdapter, "_manticore_cmd", lambda self: "/bin/manticore")
        monkeypatch.setattr(manticore_adapter.subprocess, "run", lambda *a, **k: completed())
        assert ManticoreAdapter().is_available() == ToolStatus.AVAILABLE

    def test_version_check_failure_is_configuration_error(self, monkeypatch):
        monkeypatch.setattr(ManticoreAdapter, "_manticore_cmd", lambda self: "/bin/manticore")
        monkeypatch.setattr(
            manticore_adapter.subprocess, "run", lambda *a, **k: completed(returncode=1)
        )
        assert ManticoreAdapter().is_available() == ToolStatus.CONFIGURATION_ERROR

    def test_binary_vanishes_is_not_installed(self, monkeypatch):
        def missing(*a, **k):
            raise FileNotFoundError

        monkeypatch.setattr(ManticoreAdapter, "_manticore_cmd", lambda self: "/bin/manticore")
        monkeypatch.setattr(manticore_adapter.subprocess, "run", missing)
        assert ManticoreAdapter().is_available() == ToolStatus.NOT_INSTALLED

    def test_version_check_timeout(self, monkeypatch):
        monkeypatch.setattr(ManticoreAdapter, "_manticore_cmd", lambda self: "/bin/manticore")
        monkeypatch.setattr(manticore_adapter.subprocess, "run", raise_timeout)
        assert ManticoreAdapter().is_available() == ToolStatus.CONFIGURATION_ERROR

    def test_analyze_when_not_installed_reports_error(self, monkeypatch, contract):
        monkeypatch.setattr(ManticoreAdapter, "is_available", lambda self: ToolStatus.NOT_INSTALLED)
        result = ManticoreAdapter().analyze(contract)
        assert result["status"] == "error"
        assert result["findings"] == []
        assert "not available" in result["error"]

    def test_parse_output(self, tmp_path):
        output = (
            "Traceback (most recent call last)\n"
            "REVERT at pc 0x10\n"
            "possible integer overflow in add\n"
            "reentrancy risk on withdraw\n"
            "all fine\n"
        )
        findings = ManticoreAdapter()._parse_manticore_output(output, "C.sol", str(tmp_path))
        categories = [f["category"] for f in findings]
        assert categories == ["assertion_failure", "integer_overflow", "reentrancy"]
        assert findings[2]["severity"] == "CRITICAL"
        assert findings[0]["location"]["file"] == "C.sol"

    def test_parse_output_clean_and_usage_error(self, tmp_path):
        adapter = ManticoreAdapter()
        assert adapter._parse_manticore_output("nothing here", "C.sol", str(tmp_path)) == []
        usage = "usage: manticore ...\nerror: unrecognized arguments: --x\nREVERT"
        assert adapter._parse_manticore_output(usage, "C.sol", str(tmp_path)) == []

    def test_parse_output_reports_generated_testcases(self, tmp_path):
        (tmp_path / "a.tx").write_text("x")
        (tmp_path / "b.tx").write_text("y")
        findings = ManticoreAdapter()._parse_manticore_output("", "C.sol", str(tmp_path))
        assert [f["id"] for f in findings] == ["manticore-testcases"]
        assert "2" in findings[0]["title"]

    def test_analyze_success_with_mocked_subprocess(self, monkeypatch, contract):
        monkeypatch.setattr(ManticoreAdapter, "is_available", lambda self: ToolStatus.AVAILABLE)
        monkeypatch.setattr(ManticoreAdapter, "_manticore_cmd", lambda self: "/bin/manticore")
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            seen["timeout"] = kwargs["timeout"]
            return completed(stdout="REVERT somewhere\n")

        monkeypatch.setattr(manticore_adapter.subprocess, "run", fake_run)
        result = ManticoreAdapter().analyze(contract, timeout=7)
        assert result["status"] == "success"
        assert len(result["findings"]) == 1
        assert seen["timeout"] == 7
        assert seen["cmd"][0] == "/bin/manticore"
        assert result["metadata"]["contract_name"] == "C"

    def test_analyze_timeout(self, monkeypatch, contract):
        monkeypatch.setattr(ManticoreAdapter, "is_available", lambda self: ToolStatus.AVAILABLE)
        monkeypatch.setattr(ManticoreAdapter, "_manticore_cmd", lambda self: "/bin/manticore")
        monkeypatch.setattr(manticore_adapter.subprocess, "run", raise_timeout)
        result = ManticoreAdapter().analyze(contract, timeout=3)
        assert result["status"] == "timeout"
        assert result["findings"] == []
        assert "3s" in result["error"]


# ------------------------------------------------------------------- oyente


class TestOyente:
    def test_is_available_with_and_without_cli(self, monkeypatch):
        # Pattern-analysis fallback means the adapter is available either way.
        monkeypatch.setattr(oyente_adapter.shutil, "which", lambda name: "/bin/oyente")
        assert OyenteAdapter().is_available() == ToolStatus.AVAILABLE
        monkeypatch.setattr(oyente_adapter.shutil, "which", lambda name: None)
        assert OyenteAdapter().is_available() == ToolStatus.AVAILABLE

    def test_not_installed_uses_pattern_fallback(self, monkeypatch, contract):
        monkeypatch.setattr(oyente_adapter.shutil, "which", lambda name: None)

        def boom(*a, **k):
            raise AssertionError("subprocess must not run when oyente is missing")

        monkeypatch.setattr(oyente_adapter.subprocess, "run", boom)
        result = OyenteAdapter().analyze(contract)
        assert result["status"] == "success"
        assert result["metadata"]["mode"] == "pattern_analysis"
        assert [f["type"] for f in result["findings"]] == ["time_dependency"]

    def test_parse_cli_json_output(self, monkeypatch, contract):
        monkeypatch.setattr(oyente_adapter.shutil, "which", lambda name: "/bin/oyente")
        payload = {"vulnerabilities": [{"type": "Reentrancy", "line": 12, "message": "bad"}]}
        monkeypatch.setattr(
            oyente_adapter.subprocess, "run", lambda *a, **k: completed(json.dumps(payload))
        )
        result = OyenteAdapter().analyze(contract)
        assert result["status"] == "success"
        assert result["metadata"]["mode"] == "cli"
        (finding,) = result["findings"]
        assert finding["type"] == "reentrancy"
        assert finding["location"]["line"] == 12
        assert finding["message"] == "bad"
        assert finding["id"].startswith("OYE-")

    def test_parse_cli_unknown_type_gets_defaults(self):
        findings = OyenteAdapter()._normalize_cli_output([{"type": "Weird Thing"}], "C.sol")
        assert findings[0]["type"] == "weird_thing"
        assert findings[0]["severity"] == "Medium"
        assert findings[0]["swc_id"] is None

    def test_empty_cli_output_falls_back_to_patterns(self, monkeypatch, contract):
        monkeypatch.setattr(oyente_adapter.shutil, "which", lambda name: "/bin/oyente")
        monkeypatch.setattr(oyente_adapter.subprocess, "run", lambda *a, **k: completed(""))
        result = OyenteAdapter().analyze(contract)
        assert result["metadata"]["mode"] == "pattern_analysis"

    def test_cli_timeout(self, monkeypatch, contract):
        monkeypatch.setattr(oyente_adapter.shutil, "which", lambda name: "/bin/oyente")
        monkeypatch.setattr(oyente_adapter.subprocess, "run", raise_timeout)
        result = OyenteAdapter().analyze(contract, timeout=1)
        assert result["status"] == "timeout"
        assert result["findings"] == []
        assert "timeout" in result["error"]

    def test_cli_crash_falls_back_to_patterns(self, monkeypatch, contract):
        monkeypatch.setattr(oyente_adapter.shutil, "which", lambda name: "/bin/oyente")
        monkeypatch.setattr(
            oyente_adapter.subprocess, "run", lambda *a, **k: completed("not json {")
        )
        result = OyenteAdapter().analyze(contract)
        assert result["status"] == "success"
        assert result["metadata"]["mode"] == "pattern_analysis"

    def test_unreadable_contract_reports_error(self, monkeypatch, tmp_path):
        monkeypatch.setattr(oyente_adapter.shutil, "which", lambda name: None)
        result = OyenteAdapter().analyze(str(tmp_path / "missing.sol"))
        assert result["status"] == "error"
        assert result["findings"] == []


# ------------------------------------------------------------------- pakala

FLASH_SOURCE = (
    "pragma solidity ^0.8.20;\n"
    "contract V {\n"
    "    function flashLoan() external {}\n"
    "    function onFlashLoan() external {}\n"
    "}\n"
)

PAKALA_ITEM = {
    "type": "flash_loan_multi_tx",
    "line": 3,
    "file": "V.sol",
    "related_lines": [4],
    "config": pakala_adapter.MULTI_TX_PATTERNS["flash_loan_multi_tx"],
}


class TestPakala:
    def test_is_available_with_and_without_cli(self, monkeypatch):
        monkeypatch.setattr(pakala_adapter.shutil, "which", lambda name: "/bin/pakala")
        assert PakalaAdapter().is_available() == ToolStatus.AVAILABLE
        monkeypatch.setattr(pakala_adapter.shutil, "which", lambda name: None)
        assert PakalaAdapter().is_available() == ToolStatus.AVAILABLE

    def test_not_installed_uses_pattern_fallback(self, monkeypatch, tmp_path):
        path = tmp_path / "V.sol"
        path.write_text(FLASH_SOURCE)
        monkeypatch.setattr(pakala_adapter.shutil, "which", lambda name: None)

        def boom(*a, **k):
            raise AssertionError("subprocess must not run when pakala is missing")

        monkeypatch.setattr(pakala_adapter.subprocess, "run", boom)
        result = PakalaAdapter().analyze(str(path))
        assert result["status"] == "success"
        assert result["metadata"]["mode"] == "multi_tx_pattern_analysis"
        assert "flash_loan_multi_tx" in {f["type"] for f in result["findings"]}

    def test_parse_cli_json_output(self, monkeypatch, contract):
        monkeypatch.setattr(pakala_adapter.shutil, "which", lambda name: "/bin/pakala")
        monkeypatch.setattr(
            pakala_adapter.subprocess,
            "run",
            lambda *a, **k: completed(json.dumps([{"type": "x"}])),
        )
        # Items without a "config" are not normalizable and are dropped.
        result = PakalaAdapter().analyze(contract)
        assert result["metadata"]["mode"] == "cli"
        assert result["findings"] == []

    def test_normalize_findings(self):
        (finding,) = PakalaAdapter().normalize_findings(
            [PAKALA_ITEM, "junk", {"type": "no-config"}]
        )
        assert finding["id"].startswith("PKL-")
        assert finding["type"] == "flash_loan_multi_tx"
        assert finding["severity"] == "Critical"
        assert finding["location"] == {"file": "V.sol", "line": 3, "function": ""}
        assert "related lines: 4" in finding["message"]
        assert PakalaAdapter().normalize_findings([]) == []

    def test_cli_timeout_falls_back_to_patterns(self, monkeypatch, tmp_path):
        path = tmp_path / "V.sol"
        path.write_text(FLASH_SOURCE)
        monkeypatch.setattr(pakala_adapter.shutil, "which", lambda name: "/bin/pakala")
        monkeypatch.setattr(pakala_adapter.subprocess, "run", raise_timeout)
        result = PakalaAdapter().analyze(str(path), timeout=1)
        assert result["status"] == "success"
        assert result["metadata"]["mode"] == "multi_tx_pattern_analysis"

    def test_cli_bad_json_falls_back_to_patterns(self, monkeypatch, contract):
        monkeypatch.setattr(pakala_adapter.shutil, "which", lambda name: "/bin/pakala")
        monkeypatch.setattr(pakala_adapter.subprocess, "run", lambda *a, **k: completed("{bad"))
        result = PakalaAdapter().analyze(contract)
        assert result["metadata"]["mode"] == "multi_tx_pattern_analysis"

    def test_unreadable_contract_reports_error(self, monkeypatch, tmp_path):
        monkeypatch.setattr(pakala_adapter.shutil, "which", lambda name: None)
        result = PakalaAdapter().analyze(str(tmp_path / "missing.sol"))
        assert result["status"] == "error"
