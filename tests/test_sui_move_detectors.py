"""Sui-specific Move detectors: flash loans, hot-potato receipts and mutating queries.

Fixtures: benchmarks/datasets/sui-move-poc/{nemo-flash-query,flash-receipt-drop}.
"""

from pathlib import Path

import pytest

from miesc.adapters.move_adapter import MoveAnalyzer

ROOT = Path(__file__).resolve().parent.parent
POC = ROOT / "benchmarks" / "datasets" / "sui-move-poc"


def _findings(path_or_src, tmp_path=None):
    analyzer = MoveAnalyzer()
    if isinstance(path_or_src, Path):
        return analyzer.detect_vulnerabilities(analyzer.parse(path_or_src))
    f = tmp_path / "m.move"
    f.write_text(path_or_src)
    return analyzer.detect_vulnerabilities(analyzer.parse(f))


def _patterns(findings):
    return sorted(f["description"].split("\n")[0].removeprefix("Pattern: ") for f in findings)


# --- PoC corpus -------------------------------------------------------------------------------


def test_nemo_vulnerable_flags_both_root_causes():
    fs = _findings(POC / "nemo-flash-query" / "sources" / "market_vulnerable.move")
    assert _patterns(fs) == ["mutating_query", "public_flash_loan_without_receipt"]
    by = {f["description"].split("\n")[0]: f for f in fs}
    assert by["Pattern: public_flash_loan_without_receipt"]["severity"] == "High"
    assert by["Pattern: mutating_query"]["severity"] == "Medium"


def test_receipt_drop_vulnerable_reported_once():
    fs = _findings(POC / "flash-receipt-drop" / "sources" / "lender_vulnerable.move")
    assert _patterns(fs) == ["droppable_flash_receipt"]


@pytest.mark.parametrize(
    "rel",
    [
        "nemo-flash-query/sources/market_fixed.move",
        "nemo-flash-query/tests/nemo_tests.move",
        "flash-receipt-drop/sources/lender_fixed.move",
        "flash-receipt-drop/tests/receipt_tests.move",
    ],
)
def test_patched_and_test_modules_are_clean(rel):
    assert _findings(POC / rel) == []


def test_whole_corpus_has_no_finding_outside_labelled_vulnerable_files():
    vulnerable = {
        "cetus-checked-shlw/sources/math_u256_vulnerable.move",
        "nemo-flash-query/sources/market_vulnerable.move",
        "flash-receipt-drop/sources/lender_vulnerable.move",
    }
    for f in sorted(POC.rglob("*.move")):
        rel = f.relative_to(POC).as_posix()
        if rel not in vulnerable:
            assert _findings(f) == [], rel


# --- detector edge cases ----------------------------------------------------------------------


def test_package_visibility_flash_loan_is_not_flagged(tmp_path):
    src = """module a::m;
public struct P has drop { r: u64 }
public(package) fun flash_loan(p: &mut P, amount: u64): u64 { p.r = p.r - amount; amount }
"""
    assert _findings(src, tmp_path) == []


def test_receipt_flagged_only_when_droppable(tmp_path):
    src = """module a::m;
public struct LoanReceipt has store { amount: u64 }
"""
    assert _findings(src, tmp_path) == []
    src2 = """module a::m;
public struct LoanReceipt has drop, store { amount: u64 }
"""
    assert _patterns(_findings(src2, tmp_path)) == ["droppable_flash_receipt"]


def test_query_taking_shared_ref_is_clean(tmp_path):
    src = """module a::m;
public struct M has drop { x: u64 }
public fun get_x(m: &M): u64 { m.x }
public fun get_and_check(m: &mut M): u64 { assert!(m.x == 0, 0); m.x }
"""
    assert _findings(src, tmp_path) == []


def test_move_addition_is_not_reported_as_unchecked(tmp_path):
    # Move aborts on +, - and * overflow; reporting them was a false positive.
    src = """module a::m;
public fun add(a: u64, b: u64): u64 { a + b * 2 - 1 }
"""
    assert _findings(src, tmp_path) == []


# --- exact model of the Nemo PoC numbers --------------------------------------------------------


def test_model_nemo_attack_numbers():
    scale = 1_000_000

    def index_of(sy, py):
        return sy * scale // py

    sy, py = 1_000_000, 1_000_000
    assert 100_000 * index_of(sy, py) // scale == 100_000  # fair price
    sy -= 900_000  # receipt-free flash loan
    assert 100_000 * index_of(sy, py) // scale == 10_000  # 10x cheaper after the query refresh
    assert 900_000 * 5 // 10_000 == 450  # fixed version fee
