/// Patched: the receipt has no abilities, so the only way to get rid of it is
/// `repay`. A borrower that drops it does not compile.
module flash_receipt_drop::lender_fixed;

const EInsufficientRepayment: u64 = 1;

public struct Pool has drop, store { reserve: u64 }

public struct FlashReceipt { amount: u64 }

public fun new(reserve: u64): Pool { Pool { reserve } }

public fun borrow(pool: &mut Pool, amount: u64): (u64, FlashReceipt) {
    pool.reserve = pool.reserve - amount;
    (amount, FlashReceipt { amount })
}

public fun repay(pool: &mut Pool, payment: u64, receipt: FlashReceipt) {
    let FlashReceipt { amount } = receipt;
    assert!(payment >= amount, EInsufficientRepayment);
    pool.reserve = pool.reserve + payment;
}

public fun reserve(pool: &Pool): u64 { pool.reserve }
