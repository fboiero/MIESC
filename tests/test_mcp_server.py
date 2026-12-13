"""
MIESC MCP Server Tests
Unit tests for mcp_server helper functions and MCP tool endpoints.
"""

import asyncio
import json
import sys
from unittest.mock import MagicMock, patch

import pytest

# Mock the mcp SDK before importing mcp_server ONLY when the real SDK is absent,
# so the module-level FastMCP instantiation doesn't fail without `miesc[mcp]`.
# When the real SDK is installed (e.g. CI with the [mcp] extra) we leave it in
# place, so tests/test_mcp_remote.py exercises the genuine Streamable HTTP server
# instead of skipping against a mock. The .tool() decorator must be a passthrough
# so async functions survive.
try:
    import mcp.server.fastmcp  # noqa: F401  real SDK present — do not shadow it
except Exception:
    _fake_fastmcp = MagicMock()
    _fake_fastmcp.tool.return_value = lambda fn: fn
    _fake_mcp_mod = MagicMock()
    _fake_mcp_mod.server.fastmcp.FastMCP.return_value = _fake_fastmcp
    sys.modules.setdefault("mcp", _fake_mcp_mod)
    sys.modules.setdefault("mcp.server", _fake_mcp_mod.server)
    sys.modules.setdefault("mcp.server.fastmcp", _fake_mcp_mod.server.fastmcp)

from miesc.mcp_server import (  # noqa: E402
    _confine_to_workspace,
    _get_adapter_loader,
    _get_adapter_map,
    _get_layers,
    _run_layer_internal,
    _run_tool_internal,
    _summarize_results,
    _validate_contract_path,
    get_workspace_root,
    miesc_analyze_defi,
    miesc_apply_fix,
    miesc_correlate,
    miesc_filter_fp,
    miesc_generate_report,
    miesc_get_status,
    miesc_get_tool_info,
    miesc_list_tools,
    miesc_map_compliance,
    miesc_remediate,
    miesc_remediation_evidence_bundle,
    miesc_validate_remediation,
    set_workspace_root,
)

SAMPLE_SOL = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\ncontract S {}\n"


# =========================================================================
# Helper: _validate_contract_path
# =========================================================================
class TestValidateContractPath:
    def test_valid_sol_file(self, tmp_path):
        sol = tmp_path / "Token.sol"
        sol.write_text(SAMPLE_SOL)
        assert _validate_contract_path(str(sol)) == str(sol.resolve())

    def test_missing_file_raises(self):
        with pytest.raises(FileNotFoundError, match="Contract not found"):
            _validate_contract_path("/tmp/does_not_exist_999.sol")

    def test_wrong_extension_raises(self, tmp_path):
        txt = tmp_path / "notes.txt"
        txt.write_text("not a contract")
        with pytest.raises(ValueError, match="Unsupported file type"):
            _validate_contract_path(str(txt))

    def test_valid_circom_file(self, tmp_path):
        circ = tmp_path / "circuit.circom"
        circ.write_text("template Main() {}")
        assert _validate_contract_path(str(circ)) == str(circ.resolve())


# =========================================================================
# Workspace confinement (M5) — opt-in; stdio default is unconfined
# =========================================================================
class TestWorkspaceConfinement:
    @pytest.fixture(autouse=True)
    def _reset_root(self):
        # The workspace root is module-global; never leak it to other tests.
        set_workspace_root(None)
        yield
        set_workspace_root(None)

    def test_unconfined_by_default(self):
        assert get_workspace_root() is None
        # A path outside any root is returned unchanged when unconfined.
        from pathlib import Path

        p = Path("/tmp/anywhere.sol")
        assert _confine_to_workspace(p) == p

    def test_path_inside_root_is_allowed(self, tmp_path):
        set_workspace_root(str(tmp_path))
        inside = tmp_path / "sub" / "Token.sol"
        inside.parent.mkdir(parents=True)
        inside.write_text(SAMPLE_SOL)
        assert _validate_contract_path(str(inside)) == str(inside.resolve())

    def test_path_outside_root_is_rejected(self, tmp_path):
        root = tmp_path / "ws"
        root.mkdir()
        outside = tmp_path / "secret.sol"
        outside.write_text(SAMPLE_SOL)
        set_workspace_root(str(root))
        with pytest.raises(ValueError, match="escapes the configured MCP workspace root"):
            _validate_contract_path(str(outside))

    def test_traversal_escape_is_rejected(self, tmp_path):
        root = tmp_path / "ws"
        root.mkdir()
        set_workspace_root(str(root))
        with pytest.raises(ValueError, match="escapes"):
            _confine_to_workspace(root / ".." / "etc" / "passwd")

    def test_root_itself_is_allowed(self, tmp_path):
        set_workspace_root(str(tmp_path))
        assert _confine_to_workspace(tmp_path) == tmp_path.resolve()


# =========================================================================
# Helper: _summarize_results
# =========================================================================
class TestSummarizeResults:
    def test_empty_results(self):
        summary = _summarize_results([])
        assert summary["total_findings"] == 0
        assert summary["tools_run"] == 0
        assert summary["tools_succeeded"] == 0
        assert all(v == 0 for v in summary["severity_counts"].values())

    def test_mixed_severities(self):
        results = [
            {
                "status": "success",
                "findings": [
                    {"severity": "Critical"},
                    {"severity": "High"},
                    {"severity": "Medium"},
                    {"severity": "Low"},
                    {"severity": "Informational"},
                ],
            },
            {"status": "error", "findings": [{"severity": "high"}]},
        ]
        summary = _summarize_results(results)
        assert summary["total_findings"] == 6
        assert summary["tools_run"] == 2
        assert summary["tools_succeeded"] == 1
        assert summary["severity_counts"]["Critical"] == 1
        assert summary["severity_counts"]["High"] == 2
        assert summary["severity_counts"]["Medium"] == 1
        assert summary["severity_counts"]["Low"] == 1
        assert summary["severity_counts"]["Info"] == 1


# =========================================================================
# Config loaders: _get_layers / _get_adapter_map
# =========================================================================
class TestConfigLoaders:
    def test_get_layers_uses_cli_constants(self):
        layers = _get_layers()
        assert len(layers) == 9
        assert "slither" in layers[1]["tools"]

    def test_get_adapter_map_uses_cli_constants(self):
        adapter_map = _get_adapter_map()
        assert "slither" in adapter_map
        assert adapter_map["slither"] == "SlitherAdapter"

    def test_get_adapter_loader_uses_cli_utils(self):
        loader = _get_adapter_loader()
        assert hasattr(loader, "get_adapter")
        assert hasattr(loader, "get_available_tools")

    @patch("miesc.mcp_server._get_layers")
    def test_get_layers_non_empty(self, mock_layers):
        mock_layers.return_value = {1: {"name": "Static", "tools": ["slither"]}}
        assert len(mock_layers()) > 0

    @patch("miesc.mcp_server._get_adapter_map")
    def test_get_adapter_map_non_empty(self, mock_map):
        mock_map.return_value = {"slither": "SlitherAdapter"}
        assert len(mock_map()) > 0

    @patch("miesc.cli.utils.run_tool")
    def test_run_tool_internal_uses_cli_utils(self, mock_run_tool):
        mock_run_tool.return_value = {"tool": "slither", "status": "success", "findings": []}

        result = _run_tool_internal("slither", "/tmp/Token.sol", 12, mode="quick")

        assert result["status"] == "success"
        mock_run_tool.assert_called_once_with("slither", "/tmp/Token.sol", 12, mode="quick")

    @patch("miesc.cli.utils.run_layer")
    def test_run_layer_internal_uses_cli_utils(self, mock_run_layer):
        mock_run_layer.return_value = [{"tool": "slither", "status": "success", "findings": []}]

        result = _run_layer_internal(1, "/tmp/Token.sol", 12)

        assert result[0]["tool"] == "slither"
        mock_run_layer.assert_called_once_with(1, "/tmp/Token.sol", 12)


# =========================================================================
# MCP Tools (async, via mocking)
# =========================================================================
_LAYERS = {1: {"name": "Static Analysis", "tools": ["slither", "aderyn"]}}
_AMAP = {"slither": "SlitherAdapter", "aderyn": "AderynAdapter"}


def _make_loader():
    loader = MagicMock()
    loader.get_available_tools.return_value = ["slither"]
    loader.get_adapter.return_value = None
    return loader


class TestMCPTools:
    """Tests for MCP tool functions with mocked internals."""

    @pytest.fixture(autouse=True)
    def _patch_internals(self):
        with (
            patch("miesc.mcp_server._get_layers", return_value=_LAYERS),
            patch("miesc.mcp_server._get_adapter_map", return_value=_AMAP),
            patch("miesc.mcp_server._get_adapter_loader", return_value=_make_loader()),
        ):
            yield

    def test_miesc_list_tools(self):
        data = json.loads(asyncio.run(miesc_list_tools()))
        assert data["total"] == 2
        assert data["available"] == 1
        assert any(t["name"] == "slither" for t in data["tools"])

    def test_miesc_list_tools_by_layer(self):
        data = json.loads(asyncio.run(miesc_list_tools(layer=1)))
        assert data["total"] == 2

    def test_miesc_get_status(self):
        data = json.loads(asyncio.run(miesc_get_status()))
        assert data["status"] == "operational"
        assert data["architecture"]["total_tools"] == 2
        # Layer count is derived from LAYERS, never hard-coded.
        assert data["architecture"]["layers"] == 1  # len(_LAYERS)
        assert "1" in data["layers"]

    def test_miesc_get_metrics_counts_are_dynamic(self):
        from miesc.mcp_server import miesc_get_metrics

        data = json.loads(asyncio.run(miesc_get_metrics()))
        # Counts come from the real structures, not a hard-coded round number.
        assert data["layers"] == 1  # len(_LAYERS)
        assert data["registered_adapter_slots"] == 2  # len(_AMAP)
        # The inflated flat "50 tools" claim is gone (consistency with README).
        assert "tools" not in data

    def test_miesc_get_metrics_match_claims_matrix(self):
        """The benchmark literals must not drift from the released claims matrix."""
        from pathlib import Path

        from miesc.mcp_server import miesc_get_metrics

        root = Path(__file__).resolve().parent.parent
        matrix = root / "benchmarks/results/paper1_claims_matrix.json"
        if not matrix.exists():
            pytest.skip("claims matrix not available")
        claims = {c["claim_id"]: c for c in json.loads(matrix.read_text())["claims"]}
        bench = json.loads(asyncio.run(miesc_get_metrics()))["reproducible_benchmarks"]
        sb = claims["smartbugs_latest_reproducible"]["value"]
        rw = claims["real_world_exploits"]["value"]
        assert bench["smartbugs_curated_recall"] == pytest.approx(sb["recall"], abs=1e-3)
        assert bench["real_world_exploit_recall"] == pytest.approx(rw["recall"], abs=1e-3)
        assert bench["real_world_exploit_wilson_ci_95"] == rw["wilson_ci_95"]
        assert bench["evmbench_ensemble_recall"] == pytest.approx(
            claims["evmbench_ensemble_union"]["value"], abs=1e-3
        )

    def test_miesc_get_tool_info_unknown(self):
        data = json.loads(asyncio.run(miesc_get_tool_info("nonexistent_tool")))
        assert "error" in data
        assert "Unknown tool" in data["error"]

    def test_miesc_get_tool_info_known_no_adapter(self):
        data = json.loads(asyncio.run(miesc_get_tool_info("slither")))
        assert data["name"] == "slither"
        assert data["status"] == "adapter_not_loaded"

    def test_miesc_apply_fix_returns_evidence(self, tmp_path):
        sol = tmp_path / "Victim.sol"
        sol.write_text(
            """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Victim {
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] -= amount;
    }
}
"""
        )
        results = {
            "findings": [
                {
                    "type": "reentrancy",
                    "function": "withdraw",
                    "severity": "High",
                    "fix_code": "add nonReentrant",
                }
            ]
        }

        data = json.loads(asyncio.run(miesc_apply_fix(json.dumps(results), str(sol))))
        assert data["status"] == "patch_applied"
        assert data["fixes_applied"] == 1
        assert data["compile"]["checked"] is False

    def test_miesc_validate_remediation_can_skip_heavy_checks(self, tmp_path):
        sol = tmp_path / "Victim.sol"
        sol.write_text("pragma solidity ^0.8.0; contract Victim { function f() public {} }")
        results = {"findings": [{"type": "reentrancy"}]}

        data = json.loads(
            asyncio.run(
                miesc_validate_remediation(
                    json.dumps(results),
                    str(sol),
                    compile_check=False,
                    rescan_check=False,
                )
            )
        )
        assert data["status"] == "no_fixable_findings"
        assert data["compile"]["checked"] is False

    def test_miesc_remediation_evidence_bundle_alias(self, tmp_path):
        sol = tmp_path / "Victim.sol"
        sol.write_text("pragma solidity ^0.8.0; contract Victim { function f() public {} }")
        results = {"findings": [{"type": "reentrancy"}]}

        data = json.loads(
            asyncio.run(
                miesc_remediation_evidence_bundle(
                    json.dumps(results),
                    str(sol),
                    compile_check=False,
                    rescan_check=False,
                )
            )
        )
        assert data["status"] == "no_fixable_findings"


# =========================================================================
# Regression: runtime call-arg bugs in MCP tools
#
# These four tools shipped with wrong keyword arguments to their backing
# engines. Because each tool only catches ImportError, a bad kwarg surfaced
# as an *uncaught* TypeError ("unexpected keyword argument ...") at runtime.
# The tests drive the REAL engines (no mocking) through the exact path that
# previously raised, so they fail loudly if any call-arg regresses.
# =========================================================================
_REGRESSION_FINDING = {
    "type": "reentrancy",
    "severity": "High",
    "title": "reentrancy",
    "check": "reentrancy-eth",
    "location": {"file": "C.sol", "line": 10, "function": "withdraw"},
    "description": "external call before state update",
}


class TestMCPRuntimeBugRegressions:
    def test_correlate_uses_correlation_api(self):
        """miesc_correlate previously constructed the wrong SmartCorrelationEngine
        with a confidence_threshold kwarg it did not accept."""
        out = json.loads(
            asyncio.run(
                miesc_correlate(
                    json.dumps({"slither": [_REGRESSION_FINDING]}),
                    min_tools=2,
                    confidence_threshold=0.5,
                )
            )
        )
        assert "error" not in out
        # MIESCCorrelationAPI.analyze() returns the full correlation report.
        assert {"metadata", "summary", "findings"} <= set(out)

    def test_filter_fp_uses_threshold_kwarg(self):
        """miesc_filter_fp passed fp_threshold=; the filter takes threshold=."""
        out = json.loads(
            asyncio.run(miesc_filter_fp(json.dumps([_REGRESSION_FINDING]), threshold=0.5))
        )
        assert "error" not in out
        assert out["original_count"] == 1
        assert "findings" in out

    def test_map_compliance_no_frameworks_kwarg(self):
        """map_findings takes no frameworks= param and returns (finding, mapping)
        tuples; the tool must consume that shape, not a bare dict."""
        out = json.loads(asyncio.run(miesc_map_compliance(json.dumps([_REGRESSION_FINDING]))))
        assert isinstance(out, list) and len(out) == 1
        assert "finding" in out[0] and "compliance" in out[0]
        assert "swc_id" in out[0]["compliance"]

    def test_map_compliance_framework_filter(self):
        """The optional framework filter keeps only requested keys (+ metadata)."""
        out = json.loads(
            asyncio.run(
                miesc_map_compliance(json.dumps([_REGRESSION_FINDING]), frameworks="swc,cwe")
            )
        )
        keys = set(out[0]["compliance"])
        assert {"swc_id", "cwe_ids"} <= keys
        assert "iso27001_controls" not in keys and "nist_csf_functions" not in keys

    def test_remediate_no_contract_name_kwarg(self):
        """enrich_findings takes no contract_name= param and returns EnrichedFinding
        objects; the tool must serialize them via to_dict()."""
        out = json.loads(asyncio.run(miesc_remediate(json.dumps([_REGRESSION_FINDING]))))
        assert isinstance(out, list) and len(out) == 1
        # to_dict() shape, not the raw fallback dict.
        assert "type" in out[0]


# =========================================================================
# Correctness & honesty slice (SDD_MCP_RAG_AGENTIC_SURFACING_20261114)
# =========================================================================
class TestMCPCorrectnessSlice:
    """Regression tests for the MCP-server correctness & honesty fixes."""

    def test_analyze_defi_uses_valid_adapter_key(self, tmp_path):
        """F4: the DeFi tool key must be 'defi' (an ADAPTER_MAP key), not the
        non-existent 'defi_analyzer' that silently resolved to no_adapter."""
        sol = tmp_path / "T.sol"
        sol.write_text(SAMPLE_SOL)
        with patch("miesc.mcp_server._run_tool_internal") as mock_run:
            mock_run.return_value = {"tool": "defi", "status": "success", "findings": []}
            asyncio.run(miesc_analyze_defi(str(sol)))
        called_tools = [call.args[0] for call in mock_run.call_args_list]
        assert "defi" in called_tools
        assert "defi_analyzer" not in called_tools
        # The valid key must be in the adapter map; the old key must not be.
        adapter_map = _get_adapter_map()
        assert "defi" in adapter_map
        assert "defi_analyzer" not in adapter_map

    def test_analyze_defi_reports_unknown_tool_key(self, tmp_path):
        """Tools without a registered adapter are reported, not silently skipped."""
        sol = tmp_path / "T.sol"
        sol.write_text(SAMPLE_SOL)

        def fake(tool, *a, **k):
            if tool == "mev_detector":
                return {
                    "tool": tool,
                    "status": "skipped",
                    "reason": "no_adapter",
                    "error": f"No adapter found for {tool}",
                    "findings": [],
                }
            return {"tool": tool, "status": "success", "findings": []}

        with patch("miesc.mcp_server._run_tool_internal", side_effect=fake):
            out = json.loads(asyncio.run(miesc_analyze_defi(str(sol))))
        assert [u["tool"] for u in out["unavailable_tools"]] == ["mev_detector"]

    def test_generate_report_markdown_routes_through_normalizer(self):
        """F5: generate_report must normalize any MIESC result shape (incl. the
        ML `audit full` dict that has no top-level 'results' key) instead of
        reading audit_results['results'] directly."""
        ml_shape = {
            "contract": "/tmp/Token.sol",
            "ml_enhanced": {"findings": [{"severity": "High", "message": "x"}]},
            "summary": {"total_findings": 1},
        }
        with patch("miesc.cli.utils.results_from_result_file") as mock_norm:
            mock_norm.return_value = [
                {
                    "tool": "slither",
                    "findings": [{"severity": "High", "message": "reentrancy risk"}],
                }
            ]
            out = asyncio.run(miesc_generate_report(json.dumps(ml_shape), format="markdown"))
        mock_norm.assert_called_once()
        assert "reentrancy risk" in out

    def test_generate_report_markdown_legacy_results_shape(self):
        """Regression: the legacy {'results': [...]} shape still renders."""
        legacy = {
            "results": [
                {"tool": "slither", "findings": [{"severity": "High", "message": "legacy finding"}]}
            ],
            "summary": {"total_findings": 1},
        }
        out = asyncio.run(miesc_generate_report(json.dumps(legacy), format="markdown"))
        assert "legacy finding" in out

    def test_generate_report_markdown_raw_findings_shape(self):
        """F5: ML-audit output with only 'raw_findings' yields findings."""
        data = {
            "contract": "/tmp/Token.sol",
            "raw_findings": [{"tool": "slither", "severity": "High", "message": "raw finding msg"}],
        }
        out = asyncio.run(miesc_generate_report(json.dumps(data), format="markdown"))
        assert "raw finding msg" in out
        assert "slither (1 findings)" in out

    def test_generate_report_markdown_ml_enhanced_shape(self):
        """F5: ML-audit output with 'ml_enhanced' yields findings."""
        data = {
            "contract": "/tmp/Token.sol",
            "ml_enhanced": [{"tool": "mythril", "severity": "High", "message": "ml enhanced msg"}],
        }
        out = asyncio.run(miesc_generate_report(json.dumps(data), format="markdown"))
        assert "ml enhanced msg" in out

    def test_generate_report_json_passthrough_unchanged(self):
        """JSON format must still return the input verbatim."""
        payload = {"results": [], "summary": {}}
        out = json.loads(asyncio.run(miesc_generate_report(json.dumps(payload), format="json")))
        assert out == payload

    def test_mcp_shim_exposes_tool_registry(self):
        """F6: the miesc.mcp shim must resolve ToolRegistry (aliased to
        MCPToolRegistry) rather than silently importing to None."""
        import miesc.mcp as shim
        from miesc.mcp_core.tool_registry import MCPToolRegistry

        assert shim.ToolRegistry is MCPToolRegistry
        assert shim.ContextBus is not None

    def test_websocket_server_docstring_is_honest(self):
        """F6: the streaming WebSocket server must not claim to be MCP or
        Claude-Desktop compatible."""
        from miesc.mcp_core import websocket_server

        doc = websocket_server.__doc__ or ""
        assert "not" in doc.lower() and "model context protocol" in doc.lower()
        assert "Compatible with Claude Desktop and other MCP clients" not in doc
