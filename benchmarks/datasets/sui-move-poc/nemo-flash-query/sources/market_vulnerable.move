/// Model of the two flaws behind the Nemo exploit on Sui (7 Sep 2025, ~US$2.6M), per
/// the project's post-mortem, written against the Sui framework:
///   1. an internal flash-loan function deployed as `public`, returning a `Coin` with
///      nothing that forces it back into the shared market;
///   2. a "query" (`get_sy_amount_in_for_exact_py_out`) that takes the market by `&mut`
///      and writes the cached price index.
/// An attacker drains SY, refreshes the index from the depleted reserve through the
/// query, buys PY at the manipulated price and keeps the loan.
/// Names follow the post-mortem; the pricing is a minimal stand-in, not Nemo's code.
module nemo_flash_query::market_vulnerable;

use sui::balance::Balance;
use sui::coin::{Self, Coin};

const SCALE: u64 = 1_000_000;
const ESlippage: u64 = 1;

/// Stand-in token types for the standardized-yield and principal tokens.
public struct SY has drop {}
public struct PY has drop {}

public struct Market has key {
    id: UID,
    sy: Balance<SY>,
    py: Balance<PY>,
    /// Cached SY-per-PY rate, scaled by SCALE.
    py_index: u64,
}

public fun create(sy: Coin<SY>, py: Coin<PY>, ctx: &mut TxContext) {
    let py_index = index_of(sy.value(), py.value());
    transfer::share_object(Market {
        id: object::new(ctx),
        sy: sy.into_balance(),
        py: py.into_balance(),
        py_index,
    });
}

fun index_of(sy_reserve: u64, py_reserve: u64): u64 {
    sy_reserve * SCALE / py_reserve
}

/// Meant to be package-internal. Public and receipt-free: the caller keeps the coin.
public fun flash_loan(market: &mut Market, amount: u64, ctx: &mut TxContext): Coin<SY> {
    coin::take(&mut market.sy, amount, ctx)
}

/// A query that mutates: refreshes the cached index from current reserves.
public fun get_sy_amount_in_for_exact_py_out(market: &mut Market, py_out: u64): u64 {
    market.py_index = index_of(market.sy.value(), market.py.value());
    py_out * market.py_index / SCALE
}

/// Swap priced from the cached index.
public fun swap_sy_for_exact_py(
    market: &mut Market,
    payment: Coin<SY>,
    py_out: u64,
    ctx: &mut TxContext,
): Coin<PY> {
    assert!(payment.value() >= py_out * market.py_index / SCALE, ESlippage);
    coin::put(&mut market.sy, payment);
    coin::take(&mut market.py, py_out, ctx)
}

public fun sy_reserve(market: &Market): u64 { market.sy.value() }

public fun py_index(market: &Market): u64 { market.py_index }
