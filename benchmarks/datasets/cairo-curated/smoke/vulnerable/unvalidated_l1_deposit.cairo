// AUDIT-REPRO seed (tier: audit-repro). Minimal Cairo 2.x reproduction of a
// publicly documented Starknet L1<->L2 messaging finding class: an #[l1_handler]
// that acts on a cross-layer message WITHOUT validating `from_address` against
// the trusted L1 sender. Label class: l1_l2_messaging. Written for MIESC
// cairo-curated; NOT copied from Caracal's detector test suite.
#[starknet::contract]
mod UnvalidatedL1Deposit {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        total_deposited: felt252,
    }

    // VULN: credits the deposit without checking that `from_address` is the
    // trusted L1 bridge contract.
    #[l1_handler]
    fn handle_deposit(ref self: ContractState, from_address: felt252, amount: felt252) {
        self.total_deposited.write(self.total_deposited.read() + amount);
    }
}
