/// Patched model: the flash loan returns a hot-potato `FlashReceipt` (no abilities: it
/// cannot be dropped, stored or copied, so the transaction aborts unless `repay` consumes
/// it), and the query reads the market immutably and caches nothing.
module nemo_flash_query::market_fixed;

use sui::balance::Balance;
use sui::coin::{Self, Coin};

const SCALE: u64 = 1_000_000;
const FEE_BPS: u64 = 5;

const EInsufficientRepayment: u64 = 1;
const ESlippage: u64 = 2;

public struct SY has drop {}
public struct PY has drop {}

public struct Market has key {
    id: UID,
    sy: Balance<SY>,
    py: Balance<PY>,
}

/// Hot potato: no `drop`, `store`, `copy` or `key`.
public struct FlashReceipt {
    amount: u64,
}

public fun create(sy: Coin<SY>, py: Coin<PY>, ctx: &mut TxContext) {
    transfer::share_object(Market {
        id: object::new(ctx),
        sy: sy.into_balance(),
        py: py.into_balance(),
    });
}

fun index_of(sy_reserve: u64, py_reserve: u64): u64 {
    sy_reserve * SCALE / py_reserve
}

public fun flash_loan(
    market: &mut Market,
    amount: u64,
    ctx: &mut TxContext,
): (Coin<SY>, FlashReceipt) {
    (coin::take(&mut market.sy, amount, ctx), FlashReceipt { amount })
}

public fun repay(market: &mut Market, payment: Coin<SY>, receipt: FlashReceipt) {
    let FlashReceipt { amount } = receipt;
    assert!(payment.value() >= amount + amount * FEE_BPS / 10_000, EInsufficientRepayment);
    coin::put(&mut market.sy, payment);
}

/// Pure query.
public fun get_sy_amount_in_for_exact_py_out(market: &Market, py_out: u64): u64 {
    py_out * index_of(market.sy.value(), market.py.value()) / SCALE
}

public fun swap_sy_for_exact_py(
    market: &mut Market,
    payment: Coin<SY>,
    py_out: u64,
    ctx: &mut TxContext,
): Coin<PY> {
    assert!(payment.value() >= get_sy_amount_in_for_exact_py_out(market, py_out), ESlippage);
    coin::put(&mut market.sy, payment);
    coin::take(&mut market.py, py_out, ctx)
}

public fun sy_reserve(market: &Market): u64 { market.sy.value() }
