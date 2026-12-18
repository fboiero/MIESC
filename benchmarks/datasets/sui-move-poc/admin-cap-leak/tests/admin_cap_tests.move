#[test_only]
module admin_cap_leak::admin_cap_tests;

use admin_cap_leak::treasury_fixed;
use admin_cap_leak::treasury_vulnerable;
use sui::coin;
use sui::sui::SUI;
use sui::test_scenario as ts;

const PUBLISHER: address = @0xA;
const USER: address = @0xB;
const ATTACKER: address = @0xBAD;

// An address that never received the AdminCap mints one and drains user deposits.
#[test]
fun vulnerable_anyone_mints_admin_cap_and_drains_treasury() {
    let mut sc = ts::begin(PUBLISHER);
    treasury_vulnerable::init_for_testing(ts::ctx(&mut sc));

    ts::next_tx(&mut sc, USER);
    let mut t = ts::take_shared<treasury_vulnerable::Treasury>(&sc);
    treasury_vulnerable::deposit(&mut t, coin::mint_for_testing<SUI>(5_000, ts::ctx(&mut sc)));
    ts::return_shared(t);

    ts::next_tx(&mut sc, ATTACKER);
    let mut t = ts::take_shared<treasury_vulnerable::Treasury>(&sc);
    let cap = treasury_vulnerable::new_admin_cap(ts::ctx(&mut sc));
    let stolen = treasury_vulnerable::withdraw(&cap, &mut t, 5_000, ts::ctx(&mut sc));
    assert!(stolen.value() == 5_000);
    assert!(treasury_vulnerable::balance(&t) == 0);
    transfer::public_transfer(stolen, ATTACKER);
    transfer::public_transfer(cap, ATTACKER);
    ts::return_shared(t);
    ts::end(sc);
}

// In the patched module the only AdminCap goes to the publisher; the attacker owns none.
#[test]
fun fixed_only_publisher_holds_admin_cap() {
    let mut sc = ts::begin(PUBLISHER);
    treasury_fixed::init_for_testing(ts::ctx(&mut sc));
    ts::next_tx(&mut sc, ATTACKER);
    assert!(!ts::has_most_recent_for_sender<treasury_fixed::AdminCap>(&sc));
    ts::next_tx(&mut sc, PUBLISHER);
    assert!(ts::has_most_recent_for_sender<treasury_fixed::AdminCap>(&sc));
    ts::end(sc);
}
