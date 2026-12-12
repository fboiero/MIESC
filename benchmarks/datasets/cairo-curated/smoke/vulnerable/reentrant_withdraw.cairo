// SMOKE / constructed-vulnerable (tier: smoke) — TRUE-POSITIVE host for the REENTRANCY class.
//
// Vulnerable pattern (the bug Caracal keys on, readable from the source): withdraw READS the
// caller's balance, hands control to an external (untrusted) token via IERC20Dispatcher.transfer
// — the token is an arbitrary ContractAddress — and only AFTER that call writes the balance to
// zero. A re-entrant token that calls back into withdraw while balance still holds the original
// amount drains the pool. MINIMAL reproduction: the deposit/funding path is elided (as in the
// clean twin, so balance starts at zero and the live call reverts), but the read-before-call/
// write-after shape is exactly what the detector inspects. Fix = checks-effects-interactions:
// zero the balance BEFORE the external call. NOT a one-change twin of clean_cei_withdraw — besides
// the reorder it also drops that negative's Withdrawn event/emit — but its minimal vulnerable
// counterpart (negatives/clean/clean_cei_withdraw.cairo).
//
// Caracal's reentrancy detector (src/detectors/reentrancy.rs in the pinned fork, read at HEAD
// db75d06bbf3f1872755ed615b095039e7db457ea, Cargo.toml 0.3.0, matching the installed binary) fires
// when a storage variable is read before a non-safe external call and written after it. Label
// class: reentrancy; expected_detector: reentrancy.
#[starknet::interface]
trait IERC20<TContractState> {
    fn transfer(
        ref self: TContractState, recipient: starknet::ContractAddress, amount: u256,
    ) -> bool;
}

#[starknet::contract]
mod ReentrantWithdraw {
    use starknet::{ContractAddress, get_caller_address};
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use super::{IERC20Dispatcher, IERC20DispatcherTrait};

    #[storage]
    struct Storage {
        token: ContractAddress,
        balance: Map<ContractAddress, u256>,
    }

    #[constructor]
    fn constructor(ref self: ContractState, token: ContractAddress) {
        self.token.write(token);
    }

    // VULN: the balance is READ, then the external transfer hands control out, and only THEN is the
    // balance written to zero — a reentrant token can re-enter before the write and drain the pool.
    #[external(v0)]
    fn withdraw(ref self: ContractState) {
        let caller = get_caller_address();
        let amount = self.balance.read(caller);
        assert(amount > 0, 'nothing to withdraw');
        // INTERACTION before EFFECTS: control is handed to the (untrusted) token here.
        IERC20Dispatcher { contract_address: self.token.read() }.transfer(caller, amount);
        // EFFECTS after the call: by now a re-entrant callee has already seen the stale balance.
        self.balance.write(caller, 0);
    }
}
