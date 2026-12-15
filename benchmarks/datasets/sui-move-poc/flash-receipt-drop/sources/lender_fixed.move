/// Patched: the receipt has no abilities, so the only way to get rid of it is `repay`.
/// A borrower that drops it does not compile.
module flash_receipt_drop::lender_fixed;

use sui::balance::Balance;
use sui::coin::{Self, Coin};

const EInsufficientRepayment: u64 = 1;

public struct Pool<phantom T> has key {
    id: UID,
    reserve: Balance<T>,
}

public struct FlashReceipt {
    amount: u64,
}

public fun create<T>(funds: Coin<T>, ctx: &mut TxContext) {
    transfer::share_object(Pool { id: object::new(ctx), reserve: funds.into_balance() });
}

public fun flash_borrow<T>(
    pool: &mut Pool<T>,
    amount: u64,
    ctx: &mut TxContext,
): (Coin<T>, FlashReceipt) {
    (coin::take(&mut pool.reserve, amount, ctx), FlashReceipt { amount })
}

public fun repay<T>(pool: &mut Pool<T>, payment: Coin<T>, receipt: FlashReceipt) {
    let FlashReceipt { amount } = receipt;
    assert!(payment.value() >= amount, EInsufficientRepayment);
    coin::put(&mut pool.reserve, payment);
}

public fun reserve<T>(pool: &Pool<T>): u64 { pool.reserve.value() }
