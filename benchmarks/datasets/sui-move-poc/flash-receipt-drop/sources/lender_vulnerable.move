/// Hot-potato bypass: the flash-loan receipt has the `drop` ability, so a borrower can
/// let it go out of scope and never call `repay`. Sui flash loans rely on a receipt
/// with no abilities to force repayment within the programmable transaction block.
module flash_receipt_drop::lender_vulnerable;

use sui::balance::Balance;
use sui::coin::{Self, Coin};

const EInsufficientRepayment: u64 = 1;

public struct Pool<phantom T> has key {
    id: UID,
    reserve: Balance<T>,
}

public struct FlashReceipt has drop {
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
