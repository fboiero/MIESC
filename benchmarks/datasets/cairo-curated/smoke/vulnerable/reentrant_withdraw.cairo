// SMOKE / constructed-vulnerable (tier: smoke) — TRUE-POSITIVE host for the REENTRANCY class.
//
// Exploit path (a real bug, readable from this source alone): `withdraw` READS the caller's
// `balance`, hands control to an external contract via `IERC20Dispatcher{...}.transfer(caller, amount)`
// — an untrusted callee, since the token is an arbitrary ContractAddress — and only AFTER that call
// returns does it WRITE the balance to zero. A malicious or re-entrant token (or a recipient hook it
// forwards to) can call back into `withdraw` while `balance` still holds the original amount, so the
// same funds are withdrawn repeatedly until the pool is drained. The fix is checks-effects-interactions:
// zero the balance BEFORE the external call (see the clean twin negatives/clean/clean_cei_withdraw.cairo,
// of which this is the one-change reorder).
//
// Caracal's `reentrancy` detector (src/detectors/reentrancy.rs in the pinned fork, read at HEAD
// db75d06bbf3f1872755ed615b095039e7db457ea, Cargo.toml version 0.3.0, matching the installed binary)
// fires when a storage variable is read before a non-safe external call and written after that same
// call. `balance` is read at the start and written after the transfer, so the detector is expected to
// fire here. This is the committed firing twin for NEG-009 (clean_cei_withdraw, which stays silent for
// reentrancy because it writes before the call). Label class: reentrancy; expected_detector: reentrancy.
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
