#[test_only]
module flash_receipt_drop::receipt_tests;

use flash_receipt_drop::lender_fixed;
use flash_receipt_drop::lender_vulnerable;

// Compiles and passes only because the receipt has `drop`: the borrower keeps
// the funds and silently discards the receipt.
#[test]
fun vulnerable_receipt_can_be_dropped() {
    let mut pool = lender_vulnerable::new(1_000);
    let (amount, _receipt) = lender_vulnerable::borrow(&mut pool, 1_000);
    assert!(amount == 1_000);
    assert!(lender_vulnerable::reserve(&pool) == 0);
}

// With the patched receipt the only path is repay. (Writing the drop version
// of this test against lender_fixed is a compile error: the hot potato must
// be consumed.)
#[test]
fun fixed_receipt_forces_repayment() {
    let mut pool = lender_fixed::new(1_000);
    let (amount, receipt) = lender_fixed::borrow(&mut pool, 1_000);
    lender_fixed::repay(&mut pool, amount, receipt);
    assert!(lender_fixed::reserve(&pool) == 1_000);
}
