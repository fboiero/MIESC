// AUDIT-REPRO seed (tier: audit-repro). Minimal Cairo 2.x reproduction of a
// publicly documented "unprotected upgrade / upgrade-function centralization"
// finding class (e.g. ScaleBit Starksport audit: centralization risk in the
// upgrade function). Label class: access_control. Written for MIESC cairo-curated;
// NOT copied from Caracal's detector test suite.
#[starknet::contract]
mod UnprotectedVaultUpgrade {
    use starknet::ClassHash;
    use starknet::syscalls::replace_class_syscall;
    use starknet::SyscallResultTrait;

    #[storage]
    struct Storage {
        total_assets: felt252,
    }

    // VULN: replaces the contract class with NO owner/admin check.
    #[external(v0)]
    fn upgrade(ref self: ContractState, new_class_hash: ClassHash) {
        replace_class_syscall(new_class_hash).unwrap_syscall();
    }
}
