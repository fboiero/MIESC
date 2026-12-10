// NEGATIVE / constructed-clean (null control) for the ARRAY_SPAN_MISUSE class — and a FALSE POSITIVE.
// This function is legitimate clean code: it sums a Span<u128> with pop_front in a loop and never
// touches the span after the loop. It was CLAIMED clean (committed before the scan). But Caracal's
// `use-after-pop-front` FIRED on it: the detector flags a span whose popped CONTENTS are accumulated
// into a loop-carried value (a running sum), even when that value is not returned — an over-fire on
// normal span consumption. One-variable probes (2026-12-10) isolated it: using and discarding the
// popped value per iteration is silent; a counter not derived from the contents is silent.
// Element type is u128 because use-after-pop-front skips ALL felt252 pop_front by design (they are
// the compiler's inlined Serde::deserialize plumbing); a felt252 negative would be a blind spot.
// NOT edited after the scan to change the detector's verdict (comment corrected to tell the truth).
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
