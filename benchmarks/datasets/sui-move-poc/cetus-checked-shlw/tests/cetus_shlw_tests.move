#[test_only]
module cetus_checked_shlw::cetus_shlw_tests;

use cetus_checked_shlw::clmm_math;
use cetus_checked_shlw::math_u256_fixed;
use cetus_checked_shlw::math_u256_vulnerable;

const TWO_POW_64: u128 = 1 << 64;
const TWO_POW_127: u128 = 1 << 127;

// Largest value whose shift fits: both versions agree and are exact.
#[test]
fun boundary_below_2_pow_192_is_exact() {
    let n: u256 = (1 << 192) - 1;
    let (v, v_ovf) = math_u256_vulnerable::checked_shlw(n);
    let (f, f_ovf) = math_u256_fixed::checked_shlw(n);
    assert!(!v_ovf && !f_ovf);
    assert!(v == f);
    assert!(v == ((1 << 192) - 1) << 64);
}

// n = 2^192: the true result 2^256 does not fit. The vulnerable check misses it
// and the shift silently returns 0.
#[test]
fun vulnerable_misses_overflow_at_2_pow_192() {
    let n: u256 = 1 << 192;
    let (v, v_ovf) = math_u256_vulnerable::checked_shlw(n);
    assert!(!v_ovf);
    assert!(v == 0);
    let (_, f_ovf) = math_u256_fixed::checked_shlw(n);
    assert!(f_ovf);
}

// Every n up to the faulty mask passes the vulnerable check.
#[test]
fun vulnerable_accepts_up_to_faulty_mask() {
    let mask: u256 = 0xffffffffffffffff << 192;
    let (_, v_ovf) = math_u256_vulnerable::checked_shlw(mask);
    assert!(!v_ovf);
    let (_, f_ovf) = math_u256_fixed::checked_shlw(mask);
    assert!(f_ovf);
}

// Economic impact: liquidity just above 2^127 over a price range of 2^65 (Q64.64)
// needs an astronomically large deposit, but the vulnerable path asks for 1 unit.
#[test]
fun vulnerable_delta_a_charges_one_unit_for_huge_liquidity() {
    let p0 = TWO_POW_64;
    let p1 = 3 * TWO_POW_64;
    let liquidity = TWO_POW_127 + 1;
    let delta_a = clmm_math::get_delta_a(p0, p1, liquidity, true, false);
    assert!(delta_a == 1);
}

// The patched path refuses the same position.
#[test]
#[expected_failure(abort_code = 1, location = cetus_checked_shlw::clmm_math)]
fun fixed_delta_a_aborts_on_overflow() {
    let p0 = TWO_POW_64;
    let p1 = 3 * TWO_POW_64;
    let liquidity = TWO_POW_127 + 1;
    clmm_math::get_delta_a(p0, p1, liquidity, true, true);
}

// Sanity: for a normal position both paths agree.
#[test]
fun normal_position_both_paths_agree() {
    let p0 = TWO_POW_64;
    let p1 = 2 * TWO_POW_64;
    let liquidity: u128 = 1_000_000_000;
    let v = clmm_math::get_delta_a(p0, p1, liquidity, true, false);
    let f = clmm_math::get_delta_a(p0, p1, liquidity, true, true);
    assert!(v == f);
    assert!(v == 500_000_000);
}
