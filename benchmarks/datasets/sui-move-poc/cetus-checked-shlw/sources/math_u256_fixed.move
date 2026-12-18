/// Patched `checked_shlw`: overflow is flagged exactly when n >= 2^192.
module cetus_checked_shlw::math_u256_fixed;

public fun checked_shlw(n: u256): (u256, bool) {
    let mask = 1 << 192;
    if (n >= mask) {
        (0, true)
    } else {
        ((n << 64), false)
    }
}
