// NEGATIVE / constructed-clean (null control) for the BAD_RANDOMNESS class.
// Caracal's `block-values-for-randomness` keys on a block timestamp/number used AS A RANDOMNESS
// SOURCE (hashed or reduced by modulo). This contract reads block_timestamp only to enforce a
// DEADLINE via a comparison — never hashed, never modulo'd — which is the safe side of that
// detector. Clean claim scoped to: bad_randomness. The file is written to EXERCISE a block-value
// read without using it as entropy; it is NOT edited to chase silence.
#[starknet::contract]
mod CleanTimestampDeadline {
    use starknet::get_block_timestamp;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        deadline: u64,
    }

    #[constructor]
    fn constructor(ref self: ContractState, deadline: u64) {
        self.deadline.write(deadline);
    }

    // block_timestamp used as a time bound (a comparison), NOT as entropy.
    #[external(v0)]
    fn is_open(self: @ContractState) -> bool {
        get_block_timestamp() <= self.deadline.read()
    }
}
