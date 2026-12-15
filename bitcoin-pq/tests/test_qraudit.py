"""QR-Audit classification and address decoding."""

import pytest
from qraudit import classify as c
from qraudit.addresses import script_pubkey

GENESIS_P2PK = bytes.fromhex(
    "4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e"
    "51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac"
)


@pytest.mark.parametrize(
    "addr,spk",
    [
        (
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac",
        ),
        ("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87"),
        (
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
            "0014751e76e8199196d454941c45d1b3a323f1433bd6",
        ),
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        ),
        (
            "bc1zdskuzp4ts94h87ws0c7drmev3sf9dagewj8qsylyahfyqhf800hsam4d6e",
            "52206c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef",
        ),
    ],
)
def test_address_decoding(addr, spk):
    assert script_pubkey(addr).hex() == spk


def test_bad_checksum_rejected():
    with pytest.raises(ValueError):
        script_pubkey("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5")


@pytest.mark.parametrize(
    "spk,typ,exp",
    [
        (GENESIS_P2PK, "p2pk", c.STRUCTURAL),
        (bytes.fromhex("5120" + "11" * 32), "p2tr", c.STRUCTURAL),
        (
            bytes.fromhex("5221" + "02" + "11" * 32 + "21" + "03" + "22" * 32 + "52ae"),
            "bare_multisig",
            c.STRUCTURAL,
        ),
        (bytes.fromhex("76a914" + "00" * 20 + "88ac"), "p2pkh", c.HIDDEN),
        (bytes.fromhex("0014" + "00" * 20), "p2wpkh", c.HIDDEN),
        (bytes.fromhex("0020" + "00" * 32), "p2wsh", c.HIDDEN),
        (bytes.fromhex("5220" + "00" * 32), "p2mr", c.HIDDEN),
        (bytes.fromhex("6a04deadbeef"), "op_return", c.NA),
    ],
)
def test_classification(spk, typ, exp):
    assert c.script_type(spk) == typ
    assert c.exposure(spk) == exp


def test_reuse_makes_hash_locked_output_exposed():
    spk = bytes.fromhex("0014" + "ab" * 20)
    assert c.exposure(spk, revealed={spk}) == c.REUSE
    assert c.exposure(bytes.fromhex("5220" + "ab" * 32), revealed={spk}) == c.HIDDEN


def test_migration_order_and_summary():
    reused = bytes.fromhex("0014" + "ab" * 20)
    coins = [
        c.Coin("a:0", 5_000, bytes.fromhex("0014" + "cd" * 20)),
        c.Coin("b:0", 1_000, GENESIS_P2PK),
        c.Coin("c:0", 9_000, reused),
        c.Coin("d:0", 3_000, bytes.fromhex("5120" + "11" * 32)),
    ]
    res = c.assess(coins, revealed={reused})
    assert [a.coin.outpoint for a in res] == ["d:0", "b:0", "c:0", "a:0"]
    s = c.summary(res)
    assert s["exposed_value_sats"] == 13_000
    assert abs(s["exposed_share"] - 13_000 / 18_000) < 1e-12
