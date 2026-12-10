// NEGATIVE / constructed-clean (null control) for the UNCHECKED_RETURN class.
// Caracal's `unchecked-transfer` keys on an ERC20 transfer/transfer_from whose returned bool is
// IGNORED, and `unused-return` on any ignored return value. This contract CHECKS the bool returned
// by transfer (asserts it), which is the safe side of both detectors. Clean claim scoped to:
// unchecked_return. The file is written to EXERCISE an ERC20 transfer call whose return is handled;
// it is NOT edited to chase silence.
#[starknet::interface]
trait IERC20<TContractState> {
    fn transfer(
        ref self: TContractState, recipient: starknet::ContractAddress, amount: u256,
    ) -> bool;
}

#[starknet::contract]
mod CleanCheckedTransfer {
    use starknet::ContractAddress;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use super::{IERC20Dispatcher, IERC20DispatcherTrait};

    #[storage]
    struct Storage {
        token: ContractAddress,
    }

    #[constructor]
    fn constructor(ref self: ContractState, token: ContractAddress) {
        self.token.write(token);
    }

    // The returned bool is checked, not ignored.
    #[external(v0)]
    fn pay(ref self: ContractState, to: ContractAddress, amount: u256) {
        let ok = IERC20Dispatcher { contract_address: self.token.read() }.transfer(to, amount);
        assert(ok, 'transfer failed');
    }
}
