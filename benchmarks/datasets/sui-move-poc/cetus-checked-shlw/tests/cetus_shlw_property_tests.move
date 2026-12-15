/// Property-based tests for checked_shlw. A deterministic xorshift generator draws u256
/// values uniformly across all 256-bit magnitudes (so every region, including the
/// boundary 2^192 and the faulty-mask region, is sampled), plus the exact boundaries.
/// Properties for a correct implementation:
///   P1  overflow  <=>  n >= 2^192
///   P2  !overflow  ==>  (result >> 64) == n          (the shift is lossless)
/// The patched version must satisfy both for every sample; the vulnerable version must
/// violate them on some sample.
#[test_only]
module cetus_checked_shlw::cetus_shlw_property_tests;

use cetus_checked_shlw::math_u256_fixed;
use cetus_checked_shlw::math_u256_vulnerable;

const SAMPLES: u64 = 2_000;
const BOUND: u256 = 1 << 192;

fun xorshift(x: u256): u256 {
    let mut y = x ^ (x << 13);
    y = y ^ (y >> 7);
    y ^ (y << 17)
}

/// Sample: a pseudo-random value truncated to a pseudo-random bit length (1..=255 bits,
/// or the full 256 bits when the drawn length is 255).
fun sample(state: u256): u256 {
    let bits = ((state % 255) as u8) + 1;
    let v = xorshift(state);
    if (bits == 255) { v } else { v & ((1 << bits) - 1) }
}

fun holds_fixed(n: u256): bool {
    let (r, ovf) = math_u256_fixed::checked_shlw(n);
    (ovf == (n >= BOUND)) && (ovf || (r >> 64) == n)
}

fun holds_vulnerable(n: u256): bool {
    let (r, ovf) = math_u256_vulnerable::checked_shlw(n);
    (ovf == (n >= BOUND)) && (ovf || (r >> 64) == n)
}

#[test]
fun fixed_satisfies_properties_on_all_samples() {
    let edges = vector[0, 1, BOUND - 1, BOUND, BOUND + 1, 0xffffffffffffffff << 192];
    edges.do!(|n| assert!(holds_fixed(n)));
    let mut state: u256 = 0x9e3779b97f4a7c15f39cc0605cedc834;
    let mut i = 0;
    while (i < SAMPLES) {
        state = xorshift(state);
        assert!(holds_fixed(sample(state)));
        i = i + 1;
    };
}

#[test]
fun vulnerable_violates_properties_on_some_sample() {
    let mut state: u256 = 0x9e3779b97f4a7c15f39cc0605cedc834;
    let mut violations: u64 = 0;
    let mut i = 0;
    while (i < SAMPLES) {
        state = xorshift(state);
        if (!holds_vulnerable(sample(state))) { violations = violations + 1 };
        i = i + 1;
    };
    assert!(violations > 0);
    // And deterministically at the boundary.
    assert!(!holds_vulnerable(BOUND));
}
