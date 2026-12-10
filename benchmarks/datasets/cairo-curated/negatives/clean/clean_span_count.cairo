// NEGATIVE / constructed-clean (null control) for the ARRAY_SPAN_MISUSE class — a TRUE NEGATIVE.
// POST-HOC DISCLOSURE: unlike NEG-007..011, this negative's shape was NOT pre-registered before a
// scan. It was built after one-variable probes (2026-12-10) had already shown that `use-after-pop-
// front` stays silent on this pattern, so its "expected silent" claim is confirmatory, not a blind
// prediction — it is recorded as post-hoc on purpose and does NOT count as independent evidence.
// What it exercises (the safe side of use-after-pop-front): it drains a `Span<u128>` with pop_front
// in a loop to COUNT the elements. The popped VALUES are never used in a computation or call — only
// the Some/None control flow drives a content-independent u32 counter — and the span is not used
// after the loop. Contrast: CC-016 (emit the array after pop) and NEG-011 (arithmetic on the popped
// value) both FIRE; this one stays silent, which is exactly what marks the detector's boundary.
#[starknet::contract]
mod CleanSpanCount {
    #[storage]
    struct Storage {}

    // Counts elements by draining the span; popped values are discarded, span unused after the loop.
    #[external(v0)]
    fn count(self: @ContractState, mut values: Span<u128>) -> u32 {
        let mut n: u32 = 0;
        loop {
            match values.pop_front() {
                Option::Some(_v) => { n = n + 1; },
                Option::None => { break; },
            };
        };
        n
    }
}
