// NEGATIVE / constructed-clean (null control) for the ARRAY_SPAN_MISUSE class.
// Caracal's `use-after-pop-front` keys on using an array/span AFTER elements were removed. This
// function consumes the span with pop_front in a loop and never touches it again afterwards, so
// there is no use-after-pop. Clean claim scoped to: array_span_misuse.
// Element type is u128, NOT felt252: `use-after-pop-front` on the pinned fork is live only for
// integer element types (verified 2026-12-10 — a felt252 array used after pop_front does not fire,
// a u128 one does), so a felt252 negative would sit in a type blind spot and prove nothing. u128
// keeps this in the detector's tracked space, so its silence is genuine specificity. The summation
// uses bounded u128 (not felt252) so it does not also exercise the arithmetic detector. The file is
// written to EXERCISE span pop_front on the safe side; it is NOT edited to chase silence.
#[starknet::contract]
mod CleanSpanSum {
    #[storage]
    struct Storage {}

    // Consumes the span via pop_front; the span is not used after the loop.
    #[external(v0)]
    fn sum(self: @ContractState, mut values: Span<u128>) -> u128 {
        let mut total: u128 = 0;
        loop {
            match values.pop_front() {
                Option::Some(v) => { total = total + *v; },
                Option::None => { break; },
            };
        };
        total
    }
}
