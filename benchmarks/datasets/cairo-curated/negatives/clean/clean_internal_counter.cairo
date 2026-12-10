// NEGATIVE / constructed-clean (null control) for the ARITHMETIC class.
// Caracal's `felt252-unsafe-arithmetic` keys on felt252 arithmetic with USER-CONTROLLED params.
// This contract does felt252 arithmetic on an INTERNAL counter with a CONSTANT operand (no function
// argument feeds the add), which is the safe side of that detector. Clean claim scoped to:
// arithmetic. The file is written to EXERCISE felt252 arithmetic without a user-controlled operand;
// it is NOT edited to chase silence.
#[starknet::contract]
mod CleanInternalCounter {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        counter: felt252,
    }

    // felt252 arithmetic, but the operand is a constant and no caller argument feeds the add.
    #[external(v0)]
    fn tick(ref self: ContractState) {
        self.counter.write(self.counter.read() + 1);
    }

    #[external(v0)]
    fn get(self: @ContractState) -> felt252 {
        self.counter.read()
    }
}
