/// Patched: the only `AdminCap` is created in `init` and sent to the publisher.
module admin_cap_leak::treasury_fixed;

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

public fun deposit(treasury: &mut Treasury, payment: Coin<SUI>) {
    coin::put(&mut treasury.funds, payment);
}

public fun withdraw(_: &AdminCap, treasury: &mut Treasury, amount: u64, ctx: &mut TxContext): Coin<SUI> {
    coin::take(&mut treasury.funds, amount, ctx)
}

public fun balance(treasury: &Treasury): u64 { treasury.funds.value() }

#[test_only]
public fun init_for_testing(ctx: &mut TxContext) { init(ctx) }
