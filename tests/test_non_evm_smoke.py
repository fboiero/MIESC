"""Smoke tests: each non-EVM analyzer loads, registers and yields findings on a fixture."""

from pathlib import Path

import pytest

from miesc.adapters.algorand_adapter import AlgorandAnalyzer
from miesc.adapters.cardano_adapter import CardanoAnalyzer
from miesc.adapters.move_adapter import MoveAnalyzer, register_move_analyzer
from miesc.adapters.near_adapter import NearAnalyzer, register_near_analyzer

FIXTURES = Path(__file__).parent / "fixtures" / "non_evm"

CASES = [
    (NearAnalyzer, "near_vuln.rs", {"access_control"}),
    (MoveAnalyzer, "move_vuln.move", {"public_cap_param"}),
    (CardanoAnalyzer, "cardano_vuln.ak", {"access_control"}),
    (CardanoAnalyzer, "cardano_vuln.hs", {"missing_datum_validation"}),
    (AlgorandAnalyzer, "algorand_vuln.teal", {"rekey_attack", "close_to_attack"}),
]


@pytest.mark.parametrize("cls,fixture,expected", CASES)
def test_analyzer_produces_findings(cls, fixture, expected):
    result = cls().analyze(FIXTURES / fixture)
    assert result["status"] == "success"
    assert result["findings"]
    types = {f.get("type") for f in result["findings"]}
    assert expected <= types


@pytest.mark.parametrize("cls", [NearAnalyzer, MoveAnalyzer, CardanoAnalyzer, AlgorandAnalyzer])
def test_analyzer_metadata(cls):
    a = cls()
    assert a.name and a.version and a.supported_extensions


def test_register_near_and_move_return_analyzers():
    assert isinstance(register_near_analyzer(), NearAnalyzer)
    assert isinstance(register_move_analyzer(), MoveAnalyzer)
