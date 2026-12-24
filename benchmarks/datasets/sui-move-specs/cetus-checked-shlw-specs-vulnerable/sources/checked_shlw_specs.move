/// Same specification against the vulnerable version. The prover is expected to FAIL
/// here: CI treats a successful proof of this package as an error.
module cetus_checked_shlw_specs_vulnerable::checked_shlw_specs;

use prover::prover::ensures;

#[spec(prove, target = cetus_checked_shlw::math_u256_vulnerable::checked_shlw)]
public fun vulnerable_checked_shlw_spec(n: u256): (u256, bool) {
    let (r, overflow) = cetus_checked_shlw::math_u256_vulnerable::checked_shlw(n);
    ensures(overflow == (n >= (1u256 << 192)));
    (r, overflow)
}
