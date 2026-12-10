// SMOKE seed (tier: smoke). Minimal Cairo 2.x reproduction of the Starknet "use of an array/span
// after removing element(s)" footgun — an `Array<u128>` is emptied with `pop_front` and then still
// used (emitted in an event), so downstream code sees a shorter array than the author intended.
// Label class: array_span_misuse. Written for MIESC cairo-curated; the pattern is ADAPTED (not
// copied) from the `bad` function in the detector's own test fixture in the pinned Caracal fork. It
// is a real TRUE-POSITIVE case that triggers use-after-pop-front, proving the detector is live on
// this fork for NON-felt252 element types (felt252 pop_front is skipped by design — it is the
// compiler's inlined Serde::deserialize plumbing), which is why the element type here is u128.
#[starknet::contract]
mod ArrayUseAfterPop {
    #[storage]
    struct Storage {}

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        Emitted: Emitted,
    }

    #[derive(Drop, starknet::Event)]
    struct Emitted {
        arr: Array<u128>,
    }

    // VULN: the array is used (emitted) AFTER pop_front removed an element.
    #[external(v0)]
    fn bad(ref self: ContractState) {
        let mut arr = ArrayTrait::<u128>::new();
        arr.append(1);
        let _b = arr.pop_front();
        self.emit(Emitted { arr });
    }
}
