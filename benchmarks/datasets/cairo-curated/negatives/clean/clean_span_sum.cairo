// NEGATIVE / constructed-clean (null control) for the ARRAY_SPAN_MISUSE class.
// Caracal's `use-after-pop-front` keys on using an array/span AFTER elements were removed. This
// function consumes the span with pop_front in a loop and never touches it again afterwards, so
// there is no use-after-pop. Clean claim scoped to: array_span_misuse. It counts with a bounded
// u32 (not felt252) so it does not also exercise the arithmetic detector. The file is written to
// EXERCISE span pop_front on the safe side; it is NOT edited to chase silence.
#[starknet::contract]
mod CleanSpanSum {
    #[storage]
    struct Storage {}

    // Consumes the span via pop_front; the span is not used after the loop.
    #[external(v0)]
    fn count(self: @ContractState, mut values: Span<felt252>) -> u32 {
        let mut n: u32 = 0;
        loop {
            match values.pop_front() {
                Option::Some(_) => { n += 1; },
                Option::None => { break; },
            };
        };
        n
    }
}
