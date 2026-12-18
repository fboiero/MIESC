/// Capability leak: a plain-`public` helper packs an `AdminCap` for any caller. Sui
/// access control rests on who holds the capability object, so minting it publicly
/// hands the privilege to anyone (here: withdrawing the shared treasury).
module admin_cap_leak::treasury_vulnerable;

use sui::balance::Balance;
use sui::coin::{Self, Coin};
use sui::sui::SUI;

public struct AdminCap has key, store {
    id: UID,
}

public struct Treasury has key {
    id: UID,
    funds: Balance<SUI>,
}

fun init(ctx: &mut TxContext) {
    transfer::transfer(AdminCap { id: object::new(ctx) }, ctx.sender());
    transfer::share_object(Treasury { id: object::new(ctx), funds: sui::balance::zero() });
}

/// Intended for deployment scripts; callable by anyone.
public fun new_admin_cap(ctx: &mut TxContext): AdminCap {
    AdminCap { id: object::new(ctx) }
}

public fun deposit(treasury: &mut Treasury, payment: Coin<SUI>) {
    coin::put(&mut treasury.funds, payment);
}

public fun withdraw(_: &AdminCap, treasury: &mut Treasury, amount: u64, ctx: &mut TxContext): Coin<SUI> {
    coin::take(&mut treasury.funds, amount, ctx)
}

public fun balance(treasury: &Treasury): u64 { treasury.funds.value() }

#[test_only]
public fun init_for_testing(ctx: &mut TxContext) { init(ctx) }
