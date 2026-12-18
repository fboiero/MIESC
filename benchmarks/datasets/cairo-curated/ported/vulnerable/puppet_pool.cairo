// Damn Vulnerable DeFi (Cairo) — "Puppet" lending pool.
// Ported from credence0x/cairo-damn-vulnerable-defi @ 0c807a25d9cb4ac042b0376d74d1f66012f62824
//   src/contracts/challenges/puppet/puppet_pool.cairo  (MIT).
// Port is Cairo 2.0.1 -> 2.20 SYNTAX ONLY (see ../../PROVENANCE.md). The vulnerable logic is
// preserved. Two faithful simplifications, both documented in PROVENANCE: the reentrancy guard
// is inlined as an internal bool flag (original used a separate guard contract via
// unsafe_new_contract_state, a pre-component pattern), and the unused private helper send_ether
// is dropped. Neither touches the oracle vulnerability.
//
// VULNERABILITY — business_logic / oracle price manipulation (label CC-004):
// compute_oracle_price() reads the Uniswap-v1 spot ratio (ether balance * 1e18 / token balance
// of the pair). An attacker dumps tokens into the pair to crash the spot price, so
// calculate_deposit_required() returns a tiny collateral, then borrow()s the pool's tokens for
// almost nothing. Using a manipulable spot oracle is protocol business logic; a static analyser
// is EXPECTED to miss it.

use starknet::ContractAddress;

#[starknet::interface]
trait IERC20<TContractState> {
    fn balance_of(self: @TContractState, account: ContractAddress) -> u256;
    fn allowance(self: @TContractState, owner: ContractAddress, spender: ContractAddress) -> u256;
    fn transfer(ref self: TContractState, recipient: ContractAddress, amount: u256) -> bool;
    fn transfer_from(
        ref self: TContractState, sender: ContractAddress, recipient: ContractAddress, amount: u256,
    ) -> bool;
}

// Minimal subset of the original IUniswapExchangeStorage actually called by the pool.
#[starknet::interface]
trait IUniswapExchangeStorage<TContractState> {
    fn ether_token_balance(ref self: TContractState) -> u256;
}

#[starknet::interface]
trait IPuppetPool<TContractState> {
    fn borrow(ref self: TContractState, amount: u256, recipient: ContractAddress);
    fn calculate_deposit_required(ref self: TContractState, amount: u256) -> u256;
}

#[starknet::contract]
mod puppet_pool {
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address, get_contract_address};
    use super::{
        IERC20Dispatcher, IERC20DispatcherTrait, IUniswapExchangeStorageDispatcher,
        IUniswapExchangeStorageDispatcherTrait,
    };

    const DEPOSIT_FACTOR: u256 = 2;
    const ONE_WAD: u256 = 1_000_000_000_000_000_000; // 1e18

    #[storage]
    struct Storage {
        uniswap_pair: ContractAddress,
        token: ContractAddress,
        ether_token: ContractAddress,
        deposits: Map<ContractAddress, u256>,
        entered: bool, // inlined reentrancy guard flag
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        Borrowed: Borrowed,
    }

    #[derive(Drop, starknet::Event)]
    struct Borrowed {
        account: ContractAddress,
        recipient: ContractAddress,
        deposit_required: u256,
        borrow_amount: u256,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        uniswap_pair_address: ContractAddress,
        token_address: ContractAddress,
        ether_token_address: ContractAddress,
    ) {
        self.uniswap_pair.write(uniswap_pair_address);
        self.token.write(token_address);
        self.ether_token.write(ether_token_address);
    }

    #[generate_trait]
    impl Internal of InternalTrait {
        fn guard_start(ref self: ContractState) {
            assert(!self.entered.read(), 'ReentrancyGuard: reentrant call');
            self.entered.write(true);
        }

        fn guard_end(ref self: ContractState) {
            self.entered.write(false);
        }

        fn compute_oracle_price(ref self: ContractState) -> u256 {
            let uniswap_pair = IUniswapExchangeStorageDispatcher {
                contract_address: self.uniswap_pair.read(),
            };
            let token = IERC20Dispatcher { contract_address: self.token.read() };
            (uniswap_pair.ether_token_balance() * ONE_WAD) / token.balance_of(self.uniswap_pair.read())
        }

        fn receive_ether(ref self: ContractState, from: ContractAddress, value: u256) {
            let ether_token = IERC20Dispatcher { contract_address: self.ether_token.read() };
            assert(
                ether_token.allowance(from, get_contract_address()) >= value,
                'INSUFFICIENT_ETHER_ALLOWANCE',
            );
            assert(
                ether_token.transfer_from(from, get_contract_address(), value),
                'ETH_TRANSFER_FROM_FAILED',
            );
        }
    }

    #[abi(embed_v0)]
    impl PuppetPool of super::IPuppetPool<ContractState> {
        fn borrow(ref self: ContractState, amount: u256, recipient: ContractAddress) {
            self.guard_start();

            let deposit_required = self.calculate_deposit_required(amount);

            let caller = get_caller_address();
            self.receive_ether(caller, deposit_required);

            self.deposits.write(caller, self.deposits.read(caller) + deposit_required);

            // Fails if the pool doesn't have enough tokens in liquidity
            let token = IERC20Dispatcher { contract_address: self.token.read() };
            assert(token.transfer(recipient, amount), 'TOKEN_TRANSFER_FAILED');

            self
                .emit(
                    Borrowed {
                        account: caller,
                        recipient,
                        deposit_required,
                        borrow_amount: amount,
                    },
                );

            self.guard_end();
        }

        fn calculate_deposit_required(ref self: ContractState, amount: u256) -> u256 {
            let oracle_price = self.compute_oracle_price();
            amount * oracle_price * DEPOSIT_FACTOR / ONE_WAD
        }
    }
}
