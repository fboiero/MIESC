/// Hot-potato bypass: the flash-loan receipt has the `drop` ability, so a
/// borrower can let it go out of scope and never call `repay`. Sui flash loans
/// rely on a receipt with no abilities to force repayment within the
/// programmable transaction block.
module flash_receipt_drop::lender_vulnerable;

const EInsufficientRepayment: u64 = 1;

public struct Pool has drop, store { reserve: u64 }

public struct FlashReceipt has drop { amount: u64 }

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
