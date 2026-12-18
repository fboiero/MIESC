// SMOKE / constructed-vulnerable (tier: smoke) — TRUE-POSITIVE host for the UNCHECKED_RETURN class.
//
// Vulnerable pattern (the bug Caracal keys on, readable from the source): payout DEBITS the caller's
// internal credit, then calls IERC20Dispatcher.transfer and IGNORES the returned bool. An ERC20 that
// returns false on failure (instead of reverting) leaves the credit spent with no tokens moved, so
// funds are lost while the call reports success. MINIMAL reproduction: the credit-seeding path is
// elided (credit starts at zero, so the live call only passes for amount 0), but the dropped-bool
// shape is exactly what the detector inspects. Fix = check the bool and revert. NOT a one-change twin
// of clean_checked_transfer (negatives/clean/clean_checked_transfer.cairo): besides dropping its
// assert(ok) it adds a credit Map, a debit and a new signature — its minimal vulnerable counterpart.
//
// Caracal's `unchecked-transfer` detector (src/detectors/unchecked_transfer.rs in the pinned fork,
// read at HEAD db75d06bbf3f1872755ed615b095039e7db457ea, Cargo.toml version 0.3.0, matching the
// installed binary) fires on an ERC20 `transfer`/`transfer_from` dispatcher call whose returned bool
// is dropped; `unused-return` (src/detectors/unused_return.rs) fires on the same dropped return. Both
// are expected here. Both map to OWASP SC04 → corpus class unchecked_return. This is the committed
// firing twin for NEG-010 (clean_checked_transfer, silent because it asserts the bool). Label class:
// unchecked_return; expected_detector: unchecked-transfer (and unused-return).
#[starknet::interface]
trait IERC20<TContractState> {
    fn transfer(
        ref self: TContractState, recipient: starknet::ContractAddress, amount: u256,
    ) -> bool;
}

#[starknet::contract]
mod UncheckedTransferPayout {
    use starknet::{ContractAddress, get_caller_address};
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use super::{IERC20Dispatcher, IERC20DispatcherTrait};

    #[storage]
    struct Storage {
        token: ContractAddress,
        credit: Map<ContractAddress, u256>,
    }

    #[constructor]
    fn constructor(ref self: ContractState, token: ContractAddress) {
        self.token.write(token);
    }

    // VULN: debit the internal credit, then transfer and IGNORE the returned bool. If the transfer
    // returns false (failed), the credit is already spent but the caller received nothing.
    #[external(v0)]
    fn payout(ref self: ContractState, amount: u256) {
        let caller = get_caller_address();
        let have = self.credit.read(caller);
        assert(have >= amount, 'insufficient credit');
        self.credit.write(caller, have - amount);
        // The boolean result is dropped — a failed transfer goes unnoticed.
        IERC20Dispatcher { contract_address: self.token.read() }.transfer(caller, amount);
    }
}
