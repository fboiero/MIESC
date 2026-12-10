// Damn Vulnerable DeFi (Cairo) — "Side Entrance" lender pool.
// Ported from credence0x/cairo-damn-vulnerable-defi @ 0c807a25d9cb4ac042b0376d74d1f66012f62824
//   src/contracts/challenges/side_entrance/side_entrance_lender_pool.cairo  (MIT).
// Port is Cairo 2.0.1 -> 2.20 SYNTAX ONLY (see ../../PROVENANCE.md). The vulnerable logic is
// preserved byte-for-byte.
//
// VULNERABILITY — business_logic / flash-loan accounting (label CC-003):
// flash_loan() transfers the requested amount to the caller, invokes the caller's execute()
// callback, then asserts only that the pool's token balance was restored. An attacker's
// callback can call deposit() with the borrowed funds: the deposit restores the pool balance
// (so the assert passes) AND credits balances[attacker], who then withdraw()s the pool dry.
// The flaw is that two accounting paths (repay vs deposit) satisfy the same balance check.
// A static analyser that does not model cross-call accounting is EXPECTED to miss this.

use starknet::ContractAddress;

#[starknet::interface]
trait IERC20<TContractState> {
    fn balance_of(self: @TContractState, account: ContractAddress) -> u256;
    fn transfer(ref self: TContractState, recipient: ContractAddress, amount: u256) -> bool;
    fn transfer_from(
        ref self: TContractState, sender: ContractAddress, recipient: ContractAddress, amount: u256,
    ) -> bool;
}

#[starknet::interface]
trait IFlashLoanEtherReceiver<TContractState> {
    fn execute(self: @TContractState, token: IERC20Dispatcher, amount: u256);
}

#[starknet::interface]
trait ISideEntranceLenderPool<TContractState> {
    fn deposit(ref self: TContractState, amount: u256);
    fn withdraw(ref self: TContractState);
    fn flash_loan(ref self: TContractState, amount: u256);
}

#[starknet::contract]
mod side_entrance_lender_pool {
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address, get_contract_address};
    use super::{
        IERC20Dispatcher, IERC20DispatcherTrait, IFlashLoanEtherReceiverDispatcher,
        IFlashLoanEtherReceiverDispatcherTrait,
    };

    #[storage]
    struct Storage {
        balances: Map<ContractAddress, u256>,
        ether_token: ContractAddress,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        Deposit: Deposit,
        Withdraw: Withdraw,
    }

    #[derive(Drop, starknet::Event)]
    struct Deposit {
        who: ContractAddress,
        amount: u256,
    }

    #[derive(Drop, starknet::Event)]
    struct Withdraw {
        who: ContractAddress,
        amount: u256,
    }

    #[constructor]
    fn constructor(ref self: ContractState, ether_token: ContractAddress) {
        self.ether_token.write(ether_token);
    }

    #[abi(embed_v0)]
    impl SideEntranceLenderPool of super::ISideEntranceLenderPool<ContractState> {
        fn deposit(ref self: ContractState, amount: u256) {
            assert(amount > 0, 'Amount cannot be 0');

            let caller = get_caller_address();
            self.balances.write(caller, self.balances.read(caller) + amount);

            let token = IERC20Dispatcher { contract_address: self.ether_token.read() };
            token.transfer_from(caller, get_contract_address(), amount);

            self.emit(Deposit { who: caller, amount });
        }

        fn withdraw(ref self: ContractState) {
            let caller = get_caller_address();
            let amount = self.balances.read(caller);

            assert(amount > 0, 'Balance cannot be 0');

            self.balances.write(caller, 0);

            let token = IERC20Dispatcher { contract_address: self.ether_token.read() };
            token.transfer(caller, amount);

            self.emit(Withdraw { who: caller, amount });
        }

        fn flash_loan(ref self: ContractState, amount: u256) {
            let token = IERC20Dispatcher { contract_address: self.ether_token.read() };
            let this = get_contract_address();
            let balance_before = token.balance_of(this);

            // transfer the requested amount to the caller
            token.transfer(get_caller_address(), amount);

            // call the flash loan handler
            IFlashLoanEtherReceiverDispatcher { contract_address: get_caller_address() }
                .execute(token, amount);

            assert(token.balance_of(this) >= balance_before, 'RepayFailed');
        }
    }
}
