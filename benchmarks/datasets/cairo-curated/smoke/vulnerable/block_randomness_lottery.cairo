// SMOKE / constructed-vulnerable (tier: smoke) — TRUE-POSITIVE host for the BAD_RANDOMNESS class.
//
// Vulnerable pattern (the bug Caracal keys on, readable from the source): draw derives the winning
// ticket by HASHING the block timestamp and block number (pedersen(ts, bn)) and stores it. Both
// block values are sequencer-chosen and knowable before inclusion, so the "random" winner is
// predictable/manipulable. MINIMAL reproduction: no players/prize/payout path (the entropy is the
// whole point), but the block-value-into-hash shape is exactly what the detector inspects. Fix = a
// VRF or commit-reveal, never on-chain block values. Shares only the block-value read with its clean
// twin negatives/clean/clean_timestamp_deadline.cairo, which uses block_timestamp for a deadline
// COMPARISON (never hashed/modulo'd) — a minimal vulnerable counterpart, not a one-change twin.
//
// Caracal's `block-values-for-randomness` detector (src/detectors/block_values_for_randomness.rs in
// the pinned fork, read at HEAD db75d06bbf3f1872755ed615b095039e7db457ea, Cargo.toml version 0.3.0,
// matching the installed binary) fires when a block timestamp/number (source =
// get_block_timestamp / get_block_number) flows into a HASH sink (`core::pedersen::` / `core::poseidon::`
// / `core::keccak::` / `core::sha256::` or the raw pedersen/poseidon libfuncs) or a MODULO. Here both
// block values are read and fed to `core::pedersen::pedersen`, so the detector is expected to fire.
// Mirrors the mechanism of the independent native-2x hit CC-006 (challenge6 GUESS RANDOM NUMBER),
// which fires this detector on pedersen(block_number-1, block_timestamp); this committed host is the
// self-contained (offline, no fetch) firing twin for NEG-008. Label class: bad_randomness;
// expected_detector: block-values-for-randomness.
#[starknet::contract]
mod BlockRandomnessLottery {
    use core::pedersen::pedersen;
    use starknet::{get_block_timestamp, get_block_number};
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        winning_ticket: felt252,
    }

    // VULN: the winning ticket is derived from a hash of sequencer-controlled block values, so it is
    // predictable/manipulable — not real randomness.
    #[external(v0)]
    fn draw(ref self: ContractState) {
        let ts: felt252 = get_block_timestamp().into();
        let bn: felt252 = get_block_number().into();
        let entropy = pedersen(ts, bn);
        self.winning_ticket.write(entropy);
    }

    #[external(v0)]
    fn winning_ticket(self: @ContractState) -> felt252 {
        self.winning_ticket.read()
    }
}
