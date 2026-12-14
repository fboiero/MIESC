/// Patched model: the flash loan returns a hot-potato receipt (no abilities,
/// so it cannot be dropped, stored or copied and must be consumed by `repay`
/// in the same transaction), and the query reads the market immutably.
module nemo_flash_query::market_fixed;

const SCALE: u64 = 1_000_000;
const FEE_BPS: u64 = 5;

const EInsufficientRepayment: u64 = 1;
const ESlippage: u64 = 2;

public struct Market has drop, store {
    sy_reserve: u64,
    py_reserve: u64,
}

/// Hot potato: no `drop`, `store`, `copy` or `key`.
public struct FlashReceipt {
    amount: u64,
}

public fun new(sy_reserve: u64, py_reserve: u64): Market {
    Market { sy_reserve, py_reserve }
}

fun index_of(sy_reserve: u64, py_reserve: u64): u64 {
    sy_reserve * SCALE / py_reserve
}

public fun flash_loan(market: &mut Market, amount: u64): (u64, FlashReceipt) {
    market.sy_reserve = market.sy_reserve - amount;
    (amount, FlashReceipt { amount })
}

public fun repay(market: &mut Market, payment: u64, receipt: FlashReceipt) {
    let FlashReceipt { amount } = receipt;
    assert!(payment >= amount + amount * FEE_BPS / 10_000, EInsufficientRepayment);
    market.sy_reserve = market.sy_reserve + payment;
}

/// Pure query.
public fun get_sy_amount_in_for_exact_py_out(market: &Market, py_out: u64): u64 {
    py_out * index_of(market.sy_reserve, market.py_reserve) / SCALE
}

public fun swap_sy_for_exact_py(market: &mut Market, sy_in: u64, py_out: u64): u64 {
    let required = get_sy_amount_in_for_exact_py_out(market, py_out);
    assert!(sy_in >= required, ESlippage);
    market.sy_reserve = market.sy_reserve + sy_in;
    market.py_reserve = market.py_reserve - py_out;
    py_out
}

public fun sy_reserve(market: &Market): u64 { market.sy_reserve }
