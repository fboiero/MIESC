#[test_only]
module flash_receipt_drop::receipt_tests;

use flash_receipt_drop::lender_fixed;
use flash_receipt_drop::lender_vulnerable;
use sui::coin;
use sui::sui::SUI;
use sui::test_scenario as ts;

const ADMIN: address = @0xA;
const ATTACKER: address = @0xBAD;

// Compiles and passes only because the receipt has `drop`: the borrower keeps the funds
// and silently discards the receipt.
#[test]
fun vulnerable_receipt_can_be_dropped() {
    let mut sc = ts::begin(ADMIN);
    lender_vulnerable::create(coin::mint_for_testing<SUI>(1_000, ts::ctx(&mut sc)), ts::ctx(&mut sc));
    ts::next_tx(&mut sc, ATTACKER);
    let mut pool = ts::take_shared<lender_vulnerable::Pool<SUI>>(&sc);
    let (loan, _receipt) = lender_vulnerable::flash_borrow(&mut pool, 1_000, ts::ctx(&mut sc));
    assert!(loan.value() == 1_000);
    assert!(lender_vulnerable::reserve(&pool) == 0);
    transfer::public_transfer(loan, ATTACKER);
    ts::return_shared(pool);
    ts::end(sc);
}

// With the patched receipt the only path is `repay`. (The drop version of this test
// does not compile against lender_fixed: the hot potato must be consumed.)
#[test]
fun fixed_receipt_forces_repayment() {
    let mut sc = ts::begin(ADMIN);
    lender_fixed::create(coin::mint_for_testing<SUI>(1_000, ts::ctx(&mut sc)), ts::ctx(&mut sc));
    ts::next_tx(&mut sc, ATTACKER);
    let mut pool = ts::take_shared<lender_fixed::Pool<SUI>>(&sc);
    let (loan, receipt) = lender_fixed::flash_borrow(&mut pool, 1_000, ts::ctx(&mut sc));
    lender_fixed::repay(&mut pool, loan, receipt);
    assert!(lender_fixed::reserve(&pool) == 1_000);
    ts::return_shared(pool);
    ts::end(sc);
}
