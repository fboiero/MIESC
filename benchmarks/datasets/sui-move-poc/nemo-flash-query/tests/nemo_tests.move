#[test_only]
module nemo_flash_query::nemo_tests;

use nemo_flash_query::market_fixed;
use nemo_flash_query::market_vulnerable;

// Pool: 1,000,000 SY and 1,000,000 PY (index 1.0).

// The receipt-free flash loan lets the caller walk away with the funds.
#[test]
fun vulnerable_flash_loan_is_never_repaid() {
    let mut m = market_vulnerable::new(1_000_000, 1_000_000);
    let taken = market_vulnerable::flash_loan(&mut m, 900_000);
    assert!(taken == 900_000);
    assert!(market_vulnerable::sy_reserve(&m) == 100_000);
}

// Calling the "query" changes protocol state.
#[test]
fun vulnerable_query_mutates_state() {
    let mut m = market_vulnerable::new(1_000_000, 1_000_000);
    let before = market_vulnerable::py_index(&m);
    let _ = market_vulnerable::flash_loan(&mut m, 900_000);
    let _ = market_vulnerable::get_sy_amount_in_for_exact_py_out(&mut m, 1);
    assert!(market_vulnerable::py_index(&m) != before);
}

// Attack: drain, refresh the index through the query, buy PY at a 10x discount.
#[test]
fun vulnerable_attack_buys_py_at_manipulated_price() {
    let mut m = market_vulnerable::new(1_000_000, 1_000_000);
    let fair = market_vulnerable::get_sy_amount_in_for_exact_py_out(&mut m, 100_000);
    assert!(fair == 100_000);
    let _ = market_vulnerable::flash_loan(&mut m, 900_000);
    let cheap = market_vulnerable::get_sy_amount_in_for_exact_py_out(&mut m, 100_000);
    assert!(cheap == 10_000);
    let got = market_vulnerable::swap_sy_for_exact_py(&mut m, cheap, 100_000);
    assert!(got == 100_000);
}

// The patched loan must be repaid with the fee in the same transaction.
#[test]
fun fixed_flash_loan_round_trip() {
    let mut m = market_fixed::new(1_000_000, 1_000_000);
    let (amount, receipt) = market_fixed::flash_loan(&mut m, 900_000);
    market_fixed::repay(&mut m, amount + 450, receipt);
    assert!(market_fixed::sy_reserve(&m) == 1_000_450);
}

#[test]
#[expected_failure(abort_code = 1, location = nemo_flash_query::market_fixed)]
fun fixed_flash_loan_rejects_short_repayment() {
    let mut m = market_fixed::new(1_000_000, 1_000_000);
    let (amount, receipt) = market_fixed::flash_loan(&mut m, 900_000);
    market_fixed::repay(&mut m, amount, receipt);
}

// The patched query is read-only, so the cheap price is never cached:
// the swap is priced from live reserves.
#[test]
fun fixed_query_is_read_only() {
    let m = market_fixed::new(1_000_000, 1_000_000);
    assert!(market_fixed::get_sy_amount_in_for_exact_py_out(&m, 100_000) == 100_000);
    assert!(market_fixed::get_sy_amount_in_for_exact_py_out(&m, 100_000) == 100_000);
}
