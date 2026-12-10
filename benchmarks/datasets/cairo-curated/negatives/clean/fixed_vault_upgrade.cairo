// NEGATIVE / constructed-fixed (null control). The access-control FIX of the smoke contract
// CC-001 (unprotected_vault_upgrade): `upgrade` now asserts the caller is the stored owner
// before replacing the class. Clean claim is scoped to: access_control.
// EXPECTED to silence Caracal's `unprotected-replace-class` finding. The class hash is still a
// caller-supplied argument, so `controlled-replace-class` MAY still fire; whatever Caracal
// reports is the recorded null-control result — this file is NOT edited to chase silence.
#[starknet::contract]
mod FixedVaultUpgrade {
    use starknet::{ClassHash, ContractAddress, get_caller_address};
    use starknet::syscalls::replace_class_syscall;
    use starknet::SyscallResultTrait;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        owner: ContractAddress,
        total_assets: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, owner: ContractAddress) {
        self.owner.write(owner);
    }

    // FIXED: only the stored owner may replace the class.
    #[external(v0)]
    fn upgrade(ref self: ContractState, new_class_hash: ClassHash) {
        assert(get_caller_address() == self.owner.read(), 'caller is not the owner');
        replace_class_syscall(new_class_hash).unwrap_syscall();
    }
}
