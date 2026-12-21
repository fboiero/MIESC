module 0x1::vault {
    use std::signer;

    struct AdminCap has key, store { id: u64 }
    struct Vault has key { balance: u64 }

    public fun mint_cap(): AdminCap {
        AdminCap { id: 1 }
    }

    public entry fun withdraw(account: &signer, amount: u64) acquires Vault {
        let v = borrow_global_mut<Vault>(signer::address_of(account));
        v.balance = v.balance - amount;
    }

    public fun transfer_cap(cap: AdminCap, to: address) {
        move_to(&to, cap);
    }
}
