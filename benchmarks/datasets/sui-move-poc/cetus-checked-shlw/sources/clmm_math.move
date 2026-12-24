/// Minimal model of the CLMM function that consumed `checked_shlw`:
/// the amount of token A a liquidity provider must deposit,
///   delta_a = ceil(liquidity * (sqrt_p1 - sqrt_p0) << 64 / (sqrt_p0 * sqrt_p1))
/// with Q64.64 square-root prices. If the shift silently truncates, a huge
/// liquidity position is credited for a tiny deposit.
module cetus_checked_shlw::clmm_math;

use cetus_checked_shlw::math_u256_fixed;
use cetus_checked_shlw::math_u256_vulnerable;

const EMulOverflow: u64 = 1;
const ETokenAmountOverflow: u64 = 2;

public fun get_delta_a(
    sqrt_price_0: u128,
    sqrt_price_1: u128,
    liquidity: u128,
    round_up: bool,
    patched: bool,
): u64 {
    let diff = if (sqrt_price_0 > sqrt_price_1) {
        sqrt_price_0 - sqrt_price_1
    } else {
        sqrt_price_1 - sqrt_price_0
    };
    if (diff == 0 || liquidity == 0) {
        return 0
    };
    let product = (liquidity as u256) * (diff as u256);
    let (numerator, overflowing) = if (patched) {
        math_u256_fixed::checked_shlw(product)
    } else {
        math_u256_vulnerable::checked_shlw(product)
    };
    assert!(!overflowing, EMulOverflow);
    let denominator = (sqrt_price_0 as u256) * (sqrt_price_1 as u256);
    let quotient = numerator / denominator;
    let remainder = numerator % denominator;
    let result = if (round_up && remainder > 0) { quotient + 1 } else { quotient };
    assert!(result <= 0xffffffffffffffff, ETokenAmountOverflow);
    (result as u64)
}
