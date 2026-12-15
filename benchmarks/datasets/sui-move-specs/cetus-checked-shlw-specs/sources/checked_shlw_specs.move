/// Specification of `checked_shlw`: the overflow flag is set exactly when n >= 2^192
/// (i.e. exactly when n << 64 does not fit in a u256).
/// Expected result: proved for math_u256_fixed; counterexample for math_u256_vulnerable
/// (any n in [2^192, 2^256 - 2^192], the range the Cetus exploit used).
module cetus_checked_shlw_specs::checked_shlw_specs;

use prover::prover::ensures;

#[spec(prove, target = cetus_checked_shlw::math_u256_fixed::checked_shlw)]
public fun fixed_checked_shlw_spec(n: u256): (u256, bool) {
    let (r, overflow) = cetus_checked_shlw::math_u256_fixed::checked_shlw(n);
    ensures(overflow == (n >= (1u256 << 192)));
    (r, overflow)
}
