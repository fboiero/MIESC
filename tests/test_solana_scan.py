"""
Tests for the Solana / Anchor connector (Experimental): pattern adapter,
scan routing and Radar <-> pattern corroboration.

No binary needed. The labeled fixtures live in examples/contracts/solana/
(labels.json): seven vulnerable programs, one seeded class each, and their seven
fixed counterparts.

Author: Fernando Boiero <fboiero@frvm.utn.edu.ar>
License: AGPL-3.0
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from miesc.adapters.solana_adapter import (
    SolanaPatternAdapter,
    is_solana_target,
    solana_sources,
)
from miesc.cli.commands.scan import _is_cairo_target, _is_solana_target, _solana_corroborate

_SOLANA = Path(__file__).resolve().parent.parent / "examples" / "contracts" / "solana"
_LABELS = json.loads((_SOLANA / "labels.json").read_text())

_ANCHOR = 'use anchor_lang::prelude::*;\ndeclare_id!("11111111111111111111111111111111");\n'


@pytest.fixture(scope="module")
def adapter() -> SolanaPatternAdapter:
    return SolanaPatternAdapter()


# --------------------------------------------------------------------------- #
# Labeled fixtures: every seeded class is found, the clean set stays silent    #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("filename,expected", sorted(_LABELS["vulnerable"].items()))
def test_seeded_class_is_detected(
    adapter: SolanaPatternAdapter, filename: str, expected: str
) -> None:
    result = adapter.analyze(str(_SOLANA / "vulnerable" / filename))
    assert result["status"] == "success"
    classes = {f["solana_class"] for f in result["findings"]}
    assert expected in classes, f"{filename}: expected {expected}, got {sorted(classes)}"


@pytest.mark.parametrize("filename", _LABELS["clean"])
def test_clean_counterpart_is_silent(adapter: SolanaPatternAdapter, filename: str) -> None:
    result = adapter.analyze(str(_SOLANA / "clean" / filename))
    assert result["status"] == "success"
    assert result["findings"] == [], [f["type"] for f in result["findings"]]


def test_directory_scan_covers_every_file(adapter: SolanaPatternAdapter) -> None:
    result = adapter.analyze(str(_SOLANA / "vulnerable"))
    assert result["metadata"]["files_scanned"] == len(_LABELS["vulnerable"])
    files = {Path(f["location"]["file"]).name for f in result["findings"]}
    assert files == set(_LABELS["vulnerable"])


def test_findings_are_normalized(adapter: SolanaPatternAdapter) -> None:
    findings = adapter.analyze(str(_SOLANA / "vulnerable" / "missing_signer.rs"))["findings"]
    signer = next(f for f in findings if f["solana_class"] == "missing_signer")
    assert signer["severity"] == "High"
    assert signer["cwe_id"] == "CWE-862"
    assert signer["chain"] == "solana"
    assert signer["confidence"] < 0.6  # heuristic source stays low-confidence
    assert signer["location"]["line"] > 0


def test_same_account_reported_once(adapter: SolanaPatternAdapter) -> None:
    # account_data_matching + unchecked_account_no_constraint on one AccountInfo
    # field collapse into a single unchecked_account finding.
    findings = adapter.analyze(str(_SOLANA / "vulnerable" / "type_cosplay.rs"))["findings"]
    keys = [(f["location"]["line"], f["solana_class"]) for f in findings]
    assert len(keys) == len(set(keys))


def test_missing_path_is_error(adapter: SolanaPatternAdapter, tmp_path: Path) -> None:
    assert adapter.analyze(str(tmp_path / "nope"))["status"] == "error"


# --------------------------------------------------------------------------- #
# Routing                                                                     #
# --------------------------------------------------------------------------- #


def test_anchor_file_is_solana(tmp_path: Path) -> None:
    f = tmp_path / "lib.rs"
    f.write_text(_ANCHOR)
    assert _is_solana_target(f) is True


def test_plain_rust_is_not_solana(tmp_path: Path) -> None:
    f = tmp_path / "main.rs"
    f.write_text('fn main() { println!("hi"); }\n')
    assert _is_solana_target(f) is False


def test_anchor_toml_dir_is_solana(tmp_path: Path) -> None:
    (tmp_path / "Anchor.toml").write_text("[programs.localnet]\n")
    assert _is_solana_target(tmp_path) is True


def test_mixed_tree_stays_evm(tmp_path: Path) -> None:
    (tmp_path / "lib.rs").write_text(_ANCHOR)
    (tmp_path / "Token.sol").write_text("contract T {}")
    assert _is_solana_target(tmp_path) is False


def test_solidity_and_cairo_are_not_solana(tmp_path: Path) -> None:
    sol = tmp_path / "a.sol"
    sol.write_text("contract A {}")
    cairo = tmp_path / "a.cairo"
    cairo.write_text("#[starknet::contract]")
    assert _is_solana_target(sol) is False
    assert _is_solana_target(cairo) is False
    assert _is_cairo_target(_SOLANA / "vulnerable") is False


def test_sources_skip_build_and_tests(tmp_path: Path) -> None:
    for rel in ("programs/p/src/lib.rs", "target/debug/build.rs", "tests/t.rs"):
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_ANCHOR)
    found = [p.relative_to(tmp_path).as_posix() for p in solana_sources(tmp_path)]
    assert found == ["programs/p/src/lib.rs"]
    assert is_solana_target(tmp_path) is True


# --------------------------------------------------------------------------- #
# Radar <-> pattern corroboration                                             #
# --------------------------------------------------------------------------- #


def _finding(tool: str, sclass: str, file: str, conf: float) -> dict:
    return {
        "tool": tool,
        "type": sclass,
        "solana_class": sclass,
        "confidence": conf,
        "location": {"file": file, "line": 3, "function": ""},
    }


def test_corroboration_boosts_when_both_agree() -> None:
    results = [
        {"tool": "radar", "findings": [_finding("radar", "missing_signer", "/x/lib.rs", 0.55)]},
        {"tool": "solana", "findings": [_finding("solana", "missing_signer", "/y/lib.rs", 0.40)]},
    ]
    assert _solana_corroborate(results) == 2
    assert results[0]["findings"][0]["confidence"] == 0.7
    assert results[1]["findings"][0]["cross_tool_corroborated"] == ["radar", "solana"]


def test_different_classes_do_not_corroborate() -> None:
    results = [
        {"tool": "radar", "findings": [_finding("radar", "missing_signer", "lib.rs", 0.55)]},
        {"tool": "solana", "findings": [_finding("solana", "missing_owner", "lib.rs", 0.40)]},
    ]
    assert _solana_corroborate(results) == 0


def test_evm_findings_are_untouched() -> None:
    evm = {"tool": "slither", "type": "reentrancy-eth", "confidence": 0.8, "location": {}}
    results = [{"tool": "slither", "findings": [evm]}]
    assert _solana_corroborate(results) == 0
    assert evm["confidence"] == 0.8


def test_corroboration_confidence_capped() -> None:
    results = [
        {"tool": "radar", "findings": [_finding("radar", "type_cosplay", "a.rs", 0.95)]},
        {"tool": "solana", "findings": [_finding("solana", "type_cosplay", "a.rs", 0.95)]},
    ]
    _solana_corroborate(results)
    assert results[0]["findings"][0]["confidence"] == 0.99


def test_adapter_reports_beta_maturity(adapter: SolanaPatternAdapter) -> None:
    result = adapter.analyze(str(_SOLANA / "vulnerable" / "missing_signer.rs"))
    assert result["metadata"]["maturity"] == "beta"
    assert result["findings"]
