"""Shift-overflow detector for Move (Cetus / integer-mate `checked_shlw`, May 2025).

Covers the Sui Move PoC under benchmarks/datasets/sui-move-poc/cetus-checked-shlw and
checks the arithmetic of that PoC with an exact model of Move's u256 `<<` (no abort on
overflow, high bits dropped), so the expected values in its Move tests are verified
even where the Sui CLI is not installed.
"""

from pathlib import Path

import pytest

from miesc.adapters.move_adapter import MoveAnalyzer

ROOT = Path(__file__).resolve().parent.parent
POC = ROOT / "benchmarks" / "datasets" / "sui-move-poc" / "cetus-checked-shlw"
U256 = 2**256


def _shift_findings(source_or_path):
    analyzer = MoveAnalyzer()
    if isinstance(source_or_path, Path):
        contract = analyzer.parse(source_or_path)
    else:
        tmp = ROOT / "tests" / "_tmp_shift.move"
        tmp.write_text(source_or_path)
        try:
            contract = analyzer.parse(tmp)
        finally:
            tmp.unlink()
    return [f for f in analyzer.detect_vulnerabilities(contract) if "shift" in f["message"].lower()]


# --- detector ------------------------------------------------------------------------------


def test_flags_cetus_vulnerable_checked_shlw():
    findings = _shift_findings(POC / "sources" / "math_u256_vulnerable.move")
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "High"
    assert "shift_overflow_guard_mask" in f["description"]
    assert f["location"]["line"] == 14


@pytest.mark.parametrize(
    "name",
    ["sources/math_u256_fixed.move", "sources/clmm_math.move", "tests/cetus_shlw_tests.move"],
)
def test_no_finding_on_patched_or_unrelated_code(name):
    assert _shift_findings(POC / name) == []


def test_unguarded_shift_is_not_reported():
    # Retired rule: on the Sui framework and DeepBook every unguarded shift was intentional
    # (bit packing, widening casts, round-trip checks). See sui_move_realworld_eval.py.
    src = """module a::m;
public fun scale(x: u256): u256 {
    x << 64
}
"""
    assert _shift_findings(src) == []


def test_off_by_one_guard_is_high():
    # integer-mate after the first Cetus patch (commit ffb2292).
    src = """module a::m;
public fun checked_shlw(n: u256): (u256, bool) {
    let mask = 1 << 192;
    if (n > mask) { (0, true) } else { ((n << 64), false) }
}
"""
    findings = _shift_findings(src)
    assert [f["severity"] for f in findings] == ["High"]
    assert "shift_overflow_guard_off_by_one" in findings[0]["description"]


def test_correct_guard_is_clean():
    src = """module a::m;
public fun checked_shlw(n: u256): (u256, bool) {
    let bound = 1 << 192;
    if (n >= bound) { (0, true) } else { ((n << 64), false) }
}
"""
    assert _shift_findings(src) == []


def test_guarded_shift_and_literal_shift_are_clean():
    src = """module a::m;
const ONE: u256 = 1 << 64;
public fun scale(x: u256): u256 {
    assert!(x < 1 << 192, 0);
    x << 64
}
public fun pow2(): u256 { 1 << 200 }
"""
    assert _shift_findings(src) == []


def test_comment_mentioning_mask_is_ignored():
    src = """module a::m;
public fun scale(x: u256): u256 {
    // was: let mask = 0xffffffffffffffff << 192;
    if (x >= 1 << 192) { abort 1 };
    x << 64
}
"""
    assert _shift_findings(src) == []


# --- exact model of the PoC's Move tests -----------------------------------------------------


def _shl(n, k):
    return (n << k) % U256  # Move: no abort, high bits dropped


def _vulnerable(n):
    mask = _shl(0xFFFFFFFFFFFFFFFF, 192)
    return (0, True) if n > mask else (_shl(n, 64), False)


def _fixed(n):
    return (0, True) if n >= 1 << 192 else (_shl(n, 64), False)


def _delta_a(p0, p1, liquidity, round_up, patched):
    product = liquidity * abs(p0 - p1)
    numerator, overflow = (_fixed if patched else _vulnerable)(product)
    if overflow:
        return "abort:1"
    q, r = divmod(numerator, p0 * p1)
    res = q + 1 if round_up and r else q
    return "abort:2" if res > 2**64 - 1 else res


def test_model_boundary_and_missed_overflow():
    n = (1 << 192) - 1
    assert _vulnerable(n) == _fixed(n) == (((1 << 192) - 1) << 64, False)
    assert _vulnerable(1 << 192) == (0, False)  # true value 2^256 silently becomes 0
    assert _fixed(1 << 192)[1] is True
    mask = _shl(0xFFFFFFFFFFFFFFFF, 192)
    assert _vulnerable(mask)[1] is False and _fixed(mask)[1] is True


def test_model_economic_impact():
    p0, p1, liquidity = 2**64, 3 * 2**64, 2**127 + 1
    assert _delta_a(p0, p1, liquidity, True, patched=False) == 1
    assert _delta_a(p0, p1, liquidity, True, patched=True) == "abort:1"
    assert (
        _delta_a(2**64, 2 * 2**64, 10**9, True, False)
        == _delta_a(2**64, 2 * 2**64, 10**9, True, True)
        == 500_000_000
    )
