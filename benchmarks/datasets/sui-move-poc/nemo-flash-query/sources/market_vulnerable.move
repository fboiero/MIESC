/// Simplified model of the two flaws behind the Nemo exploit on Sui
/// (7 Sep 2025, ~US$2.6M), per the project's post-mortem:
///   1. an internal flash-loan function deployed as `public`, with nothing that
///      forces the borrowed amount back into the pool;
///   2. a "query" function (`get_sy_amount_in_for_exact_py_out`) that takes the
///      market by `&mut` and writes protocol state.
/// Combined, an attacker drains reserves, refreshes the cached index from the
/// depleted state through the query, and trades at the manipulated price.
/// Names follow the post-mortem; the arithmetic is a minimal stand-in.
module nemo_flash_query::market_vulnerable;

const SCALE: u64 = 1_000_000;

public struct Market has drop, store {
    sy_reserve: u64,
    py_reserve: u64,
    /// Cached SY-per-PY rate, scaled by SCALE.
    py_index: u64,
}

public fun new(sy_reserve: u64, py_reserve: u64): Market {
    Market { sy_reserve, py_reserve, py_index: index_of(sy_reserve, py_reserve) }
}

fun index_of(sy_reserve: u64, py_reserve: u64): u64 {
    sy_reserve * SCALE / py_reserve
}

/// Meant to be package-internal. Public and receipt-free: the caller keeps `amount`.
public fun flash_loan(market: &mut Market, amount: u64): u64 {
    market.sy_reserve = market.sy_reserve - amount;
    amount
}

/// A query that mutates: refreshes the cached index from current reserves.
public fun get_sy_amount_in_for_exact_py_out(market: &mut Market, py_out: u64): u64 {
    market.py_index = index_of(market.sy_reserve, market.py_reserve);
    py_out * market.py_index / SCALE
}

/// Swap priced from the cached index.
public fun swap_sy_for_exact_py(market: &mut Market, sy_in: u64, py_out: u64): u64 {
    let required = py_out * market.py_index / SCALE;
    assert!(sy_in >= required, 0);
    market.sy_reserve = market.sy_reserve + sy_in;
    market.py_reserve = market.py_reserve - py_out;
    py_out
}

public fun sy_reserve(market: &Market): u64 { market.sy_reserve }

public fun py_index(market: &Market): u64 { market.py_index }
