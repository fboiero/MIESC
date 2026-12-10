// NEGATIVE / constructed-clean (null control) for the REENTRANCY class.
// Caracal's reentrancy family keys on a storage variable WRITTEN AFTER an external call
// (`reentrancy` / `reentrancy-benign`), a view READ of such a variable (`read-only-reentrancy`), or
// an EVENT emitted after the call (`reentrancy-events`). This withdraw follows
// checks-effects-interactions: it zeroes the balance AND emits its event BEFORE the external token
// transfer, so nothing is written, read, or emitted after the call. Clean claim scoped to:
// reentrancy. The file is written to EXERCISE an external call with surrounding state on the safe
// side; it is NOT edited to chase silence.
#[starknet::interface]
trait IERC20<TContractState> {
    fn transfer(
        ref self: TContractState, recipient: starknet::ContractAddress, amount: u256,
    ) -> bool;
}

#[starknet::contract]
mod CleanCeiWithdraw {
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

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        Withdrawn: Withdrawn,
    }

    #[derive(Drop, starknet::Event)]
    struct Withdrawn {
        account: ContractAddress,
        amount: u256,
    }

    #[constructor]
    fn constructor(ref self: ContractState, token: ContractAddress) {
        self.token.write(token);
    }

    #[external(v0)]
    fn withdraw(ref self: ContractState) {
        let caller = get_caller_address();
        let amount = self.balance.read(caller);
        assert(amount > 0, 'nothing to withdraw');
        // EFFECTS first: zero the balance and emit the event BEFORE the external call.
        self.balance.write(caller, 0);
        self.emit(Withdrawn { account: caller, amount });
        // INTERACTION last: nothing is written, read, or emitted after this call.
        IERC20Dispatcher { contract_address: self.token.read() }.transfer(caller, amount);
    }
}
