/// Vulnerable `checked_shlw`, reconstructed from the pre-patch integer-mate library
/// used by Cetus CLMM (root cause of the 22 May 2025 exploit, ~US$223M).
///
/// Intent: return (n << 64, overflow) and set overflow when n << 64 does not fit in u256,
/// i.e. when n >= 2^192.
///
/// Bug: the bound is an all-ones 64-bit mask shifted left by 192
/// (0xffffffffffffffff << 192 == 2^256 - 2^192), not 2^192. Any n in
/// [2^192, 2^256 - 2^192] passes the check, and Move's `<<` does not abort on
/// overflow: the high bits are silently dropped.
module cetus_checked_shlw::math_u256_vulnerable;

public fun checked_shlw(n: u256): (u256, bool) {
    let mask = 0xffffffffffffffff << 192;
    if (n > mask) {
        (0, true)
    } else {
        ((n << 64), false)
    }
}
