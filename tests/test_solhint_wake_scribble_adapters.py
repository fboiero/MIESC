"""Unit tests for the solhint, wake and scribble adapters with subprocess mocked.

No external tool is required: every subprocess call is replaced by a fake.
"""

import json
import subprocess
from types import SimpleNamespace

import pytest

from miesc.adapters import scribble_adapter, solhint_adapter, wake_adapter
from miesc.adapters.scribble_adapter import ScribbleAdapter
from miesc.adapters.solhint_adapter import SolhintAdapter
from miesc.adapters.wake_adapter import WakeAdapter
from miesc.core.tool_protocol import ToolStatus

SOURCE = (
    "pragma solidity ^0.8.20;\n"
    "contract A { uint x; function f(uint a) public { x = a; } }\n"
)


def completed(returncode=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


@pytest.fixture
def contract(tmp_path):
    path = tmp_path / "A.sol"
    path.write_text(SOURCE)
    return path


def raiser(exc):
    def _run(*args, **kwargs):
        raise exc

    return _run


# ---------------------------------------------------------------- solhint


class TestSolhint:
    def patch_run(self, monkeypatch, fn):
        monkeypatch.setattr(solhint_adapter.subprocess, "run", fn)

    def test_is_available(self, monkeypatch):
        self.patch_run(monkeypatch, lambda *a, **k: completed(0, "5.0.0"))
        assert SolhintAdapter().is_available() == ToolStatus.AVAILABLE

    def test_is_available_nonzero_is_config_error(self, monkeypatch):
        self.patch_run(monkeypatch, lambda *a, **k: completed(1))
        assert SolhintAdapter().is_available() == ToolStatus.CONFIGURATION_ERROR

    def test_tool_missing(self, monkeypatch, contract):
        self.patch_run(monkeypatch, raiser(FileNotFoundError("solhint")))
        adapter = SolhintAdapter()
        assert adapter.is_available() == ToolStatus.NOT_INSTALLED
        result = adapter.analyze(str(contract), verbose=False)
        assert result["status"] == "error"
        assert result["findings"] == []
        assert "not available" in result["error"]

    def test_success_parses_findings(self, monkeypatch, contract):
        issues = [
            {
                "filePath": str(contract),
                "line": 2,
                "column": 3,
                "severity": "error",
                "message": "Avoid low level calls",
                "ruleId": "avoid-low-level-calls",
            },
            {
                "filePath": str(contract),
                "line": 1,
                "column": 1,
                "severity": "warning",
                "message": "Bad naming",
                "ruleId": "func-name-mixedcase",
            },
        ]

        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return completed(0, "5.0.0")
            return completed(1, json.dumps(issues))

        self.patch_run(monkeypatch, fake_run)
        result = SolhintAdapter().analyze(str(contract), verbose=False)
        assert result["status"] == "success"
        assert result["total_issues"] == 2
        assert result["errors"] == 1
        assert result["warnings"] == 1
        first = result["findings"][0]
        assert first["severity"] == "high"
        assert first["rule"] == "avoid-low-level-calls"
        assert first["type"] == "security_issue"
        assert result["findings"][1]["type"] == "style_violation"

    def test_timeout(self, monkeypatch, contract):
        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return completed(0, "5.0.0")
            raise subprocess.TimeoutExpired(cmd, 1)

        self.patch_run(monkeypatch, fake_run)
        result = SolhintAdapter({"timeout": 1}).analyze(str(contract), verbose=False)
        assert result["status"] == "error"
        assert "timeout" in result["error"]

    def test_availability_timeout_is_config_error(self, monkeypatch):
        self.patch_run(monkeypatch, raiser(subprocess.TimeoutExpired("solhint", 5)))
        assert SolhintAdapter().is_available() == ToolStatus.CONFIGURATION_ERROR

    def test_malformed_output_yields_no_findings(self, monkeypatch, contract):
        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return completed(0, "5.0.0")
            return completed(0, "{not json", "")

        self.patch_run(monkeypatch, fake_run)
        result = SolhintAdapter().analyze(str(contract), verbose=False)
        assert result["status"] == "success"
        assert result["findings"] == []

    def test_parse_output_non_list_json(self):
        assert SolhintAdapter()._parse_output('{"a": 1}', "") == []


# ------------------------------------------------------------------- wake


class TestWake:
    @pytest.fixture
    def adapter(self):
        return WakeAdapter()

    @pytest.fixture
    def tests_dir(self, tmp_path):
        d = tmp_path / "tests"
        d.mkdir()
        (d / "test_a.py").write_text("def test_x():\n    pass\n")
        return d

    def patch_run(self, monkeypatch, fn):
        monkeypatch.setattr(wake_adapter.subprocess, "run", fn)

    def test_is_available(self, monkeypatch, adapter):
        self.patch_run(monkeypatch, lambda *a, **k: completed(0, "wake 4.0"))
        assert adapter.is_available() == ToolStatus.AVAILABLE

    def test_version_failure_is_config_error(self, monkeypatch, adapter):
        self.patch_run(monkeypatch, lambda *a, **k: completed(2, "", "broken"))
        assert adapter.is_available() == ToolStatus.CONFIGURATION_ERROR

    def test_tool_missing(self, monkeypatch, adapter, contract):
        self.patch_run(monkeypatch, raiser(FileNotFoundError("wake")))
        assert adapter.is_available() == ToolStatus.NOT_INSTALLED
        result = adapter.analyze(str(contract))
        assert result["status"] == "error"
        assert result["findings"] == []
        assert "not available" in result["error"]

    def test_success_parses_test_failures(self, monkeypatch, adapter, contract, tests_dir):
        output = (
            "tests/test_a.py::test_transfer FAILED\n"
            "    assert balance == 10\n"
            "E   AssertionError: balance mismatch\n"
        )

        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return completed(0, "wake 4.0")
            return completed(1, output, "")

        self.patch_run(monkeypatch, fake_run)
        result = adapter.analyze(str(contract), test_path=str(tests_dir))
        assert result["status"] == "success"
        titles = [f["title"] for f in result["findings"]]
        assert "Test Failure: test_transfer" in titles
        assert "Assertion Violation" in titles
        failure = next(f for f in result["findings"] if f["category"] == "test_failure")
        assert failure["severity"] == "MEDIUM"

    def test_clean_run_reports_only_pass_marker(self, monkeypatch, adapter, contract, tests_dir):
        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return completed(0, "wake 4.0")
            return completed(0, "1 passed in 0.1s\n", "")

        self.patch_run(monkeypatch, fake_run)
        result = adapter.analyze(str(contract), test_path=str(tests_dir))
        assert result["status"] == "success"
        assert [f["category"] for f in result["findings"]] == ["test_success"]
        assert "1 tests" in result["findings"][0]["title"]

    def test_no_test_directory_skips(self, monkeypatch, adapter, contract):
        self.patch_run(monkeypatch, lambda *a, **k: completed(0, "wake 4.0"))
        result = adapter.analyze(str(contract))
        assert result["status"] == "success"
        assert result["findings"] == []
        assert "No test directory" in result["metadata"]["note"]

    def test_timeout(self, monkeypatch, adapter, contract, tests_dir):
        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return completed(0, "wake 4.0")
            raise subprocess.TimeoutExpired(cmd, 1)

        self.patch_run(monkeypatch, fake_run)
        result = adapter.analyze(str(contract), test_path=str(tests_dir), timeout=1)
        assert result["status"] == "timeout"
        assert "timeout" in result["error"]

    def test_unexpected_error_is_reported(self, monkeypatch, adapter, contract, tests_dir):
        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return completed(0, "wake 4.0")
            raise OSError("boom")

        self.patch_run(monkeypatch, fake_run)
        result = adapter.analyze(str(contract), test_path=str(tests_dir))
        assert result["status"] == "error"
        assert result["error"] == "boom"

    def test_garbage_output_yields_no_findings(self, adapter):
        assert adapter._parse_wake_output("\x00\x01 ???\n{not: json", "A.sol", "tests") == []


# --------------------------------------------------------------- scribble


class TestScribble:
    @pytest.fixture
    def adapter(self):
        return ScribbleAdapter()

    def with_cli(self, monkeypatch, run):
        monkeypatch.setattr(scribble_adapter.shutil, "which", lambda name: "/usr/bin/scribble")
        monkeypatch.setattr(scribble_adapter.subprocess, "run", run)

    def without_cli(self, monkeypatch):
        monkeypatch.setattr(scribble_adapter.shutil, "which", lambda name: None)

        def no_run(*a, **k):
            raise AssertionError("subprocess must not be used without the CLI")

        monkeypatch.setattr(scribble_adapter.subprocess, "run", no_run)

    def test_is_available_with_and_without_cli(self, monkeypatch, adapter):
        self.without_cli(monkeypatch)
        assert adapter.is_available() == ToolStatus.AVAILABLE
        self.with_cli(monkeypatch, lambda *a, **k: completed())
        assert adapter.is_available() == ToolStatus.AVAILABLE

    def test_cli_success_parses_violations(self, monkeypatch, adapter, contract):
        payload = {
            "annotations_processed": 3,
            "violations": [
                {
                    "type": "invariant_violation",
                    "severity": "High",
                    "file": "A.sol",
                    "line": 2,
                    "message": "Invariant broken",
                    "annotation": "#invariant x > 0",
                }
            ],
        }
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            return completed(0, json.dumps(payload))

        self.with_cli(monkeypatch, fake_run)
        result = adapter.analyze(str(contract))
        assert seen["cmd"][0] == "scribble"
        assert result["status"] == "success"
        assert result["metadata"]["mode"] == "cli"
        assert result["metadata"]["annotations_found"] == 3
        assert len(result["findings"]) == 1
        finding = result["findings"][0]
        assert finding["type"] == "invariant_violation"
        assert finding["message"] == "Invariant broken"
        assert finding["tool"] == "scribble"

    def test_tool_missing_uses_pattern_fallback(self, monkeypatch, adapter, contract):
        self.without_cli(monkeypatch)
        result = adapter.analyze(str(contract))
        assert result["status"] == "success"
        assert result["metadata"]["mode"] == "annotation_analysis"

    def test_cli_file_not_found_falls_back(self, monkeypatch, adapter, contract):
        self.with_cli(monkeypatch, raiser(FileNotFoundError("scribble")))
        result = adapter.analyze(str(contract))
        assert result["status"] == "success"
        assert result["metadata"]["mode"] == "annotation_analysis"

    def test_timeout_falls_back(self, monkeypatch, adapter, contract):
        self.with_cli(monkeypatch, raiser(subprocess.TimeoutExpired("scribble", 1)))
        result = adapter.analyze(str(contract), timeout=1)
        assert result["status"] == "success"
        assert result["metadata"]["mode"] == "annotation_analysis"

    def test_malformed_json_falls_back(self, monkeypatch, adapter, contract):
        self.with_cli(monkeypatch, lambda *a, **k: completed(0, "{not json"))
        result = adapter.analyze(str(contract))
        assert result["status"] == "success"
        assert result["metadata"]["mode"] == "annotation_analysis"

    def test_nonzero_exit_falls_back(self, monkeypatch, adapter, contract):
        self.with_cli(monkeypatch, lambda *a, **k: completed(1, "", "error"))
        result = adapter.analyze(str(contract))
        assert result["metadata"]["mode"] == "annotation_analysis"

    def test_unreadable_contract_reports_error(self, monkeypatch, adapter, tmp_path):
        self.without_cli(monkeypatch)
        result = adapter.analyze(str(tmp_path / "missing.sol"))
        assert result["status"] == "error"
        assert result["error"]

    def test_normalize_findings_empty(self, adapter):
        assert adapter.normalize_findings([]) == []
        assert adapter.normalize_findings(None) == []
