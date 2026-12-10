// NEGATIVE / constructed-fixed (null control). The L1<->L2 messaging FIX of the smoke contract
// CC-002 (unvalidated_l1_deposit): the #[l1_handler] now asserts `from_address` equals the stored
// trusted L1 bridge before crediting. Clean claim is scoped to: l1_l2_messaging.
// EXPECTED to silence Caracal's `unchecked-l1-handler-from` finding. The felt252 `+ amount` may
// still raise `felt252-unsafe-arithmetic`; if so this file is NOT clean for `arithmetic`, and that
// is the recorded result — this file is NOT edited to chase silence.
#[starknet::contract]
mod ValidatedL1Deposit {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        l1_bridge: felt252,
        total_deposited: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, l1_bridge: felt252) {
        self.l1_bridge.write(l1_bridge);
    }

    // FIXED: reject messages from any L1 address other than the trusted bridge.
    #[l1_handler]
    fn handle_deposit(ref self: ContractState, from_address: felt252, amount: felt252) {
        assert(from_address == self.l1_bridge.read(), 'untrusted L1 sender');
        self.total_deposited.write(self.total_deposited.read() + amount);
    }
}
