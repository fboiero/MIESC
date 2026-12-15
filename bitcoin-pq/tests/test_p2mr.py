"""BIP-360 validator: official vectors, reference differential, mutations and findings."""

import json

import pytest
from qrverify import conformance, p2mr
from qrverify.tx import Tx

SPENDING = json.loads((conformance.VECTORS / "p2mr_spending.json").read_text())
CONSTRUCTION = json.loads((conformance.VECTORS / "p2mr_construction.json").read_text())


def test_all_valid_spending_vectors_validate_with_matching_intermediates():
    r = conformance.check_spending(SPENDING)
    assert r["failures"] == []
    assert r["passed"] == r["inputs"] == 12


@pytest.mark.parametrize("vec", SPENDING["invalidSpending"], ids=lambda v: v["id"])
def test_invalid_spending_vector_rejected_with_its_error(vec):
    tx = Tx.parse(bytes.fromhex(vec["given"]["rawTx"]))
    u = vec["given"]["utxoSpent"]
    with pytest.raises(p2mr.ValidationError) as e:
        p2mr.validate_input(tx, 0, [(u["amountSats"], bytes.fromhex(u["scriptPubKey"]))])
    assert str(e.value) == vec["expected"]["error"]


def test_construction_vectors_commit_to_expected_roots():
    r = conformance.check_construction(CONSTRUCTION)
    assert r["failures"] == [] and r["passed"] == r["leaves"] > 0


def test_differential_against_reference_implementation():
    r = conformance.check_differential(conformance._load_ref(), seed=7, trees=60)
    assert r["disagree"] == []
    assert r["agree"] == r["leaves"] > 0


def test_control_block_size_boundaries():
    assert conformance.check_boundaries()["failures"] == []


def test_sampled_witness_mutations_are_rejected():
    # Full sweep (every bit) runs in `python -m qrverify.conformance`; here one input.
    group = SPENDING["scriptPathSpending"][0]
    raw = bytes.fromhex(group["auxiliary"]["fullySignedTx"])
    prevouts = [
        (u["amountSats"], bytes.fromhex(u["scriptPubKey"])) for u in group["given"]["utxosSpent"]
    ]
    witness = Tx.parse(raw).vin[0].witness
    for e, elem in enumerate(witness):
        for bit in range(0, len(elem) * 8, 13):
            tx = Tx.parse(raw)
            m = bytearray(elem)
            m[bit // 8] ^= 1 << (bit % 8)
            tx.vin[0].witness[e] = bytes(m)
            with pytest.raises(p2mr.ValidationError):
                p2mr.validate_input(tx, 0, prevouts)


def test_finding_empty_leaf_script_valid_under_spec_but_refused_by_reference():
    """BIP-360 Script Validation places no lower bound on the leaf script size, so an
    empty tapscript leaf commits to a valid output and is spendable with a truthy stack;
    the reference implementation refuses to construct it ("script is required")."""
    ref = conformance._load_ref()
    other = p2mr.tapleaf_hash(b"\x51", 0xC0)
    root = p2mr.tapbranch_hash(p2mr.tapleaf_hash(b"", 0xC0), other)
    control = bytes([0xC1]) + other
    spk = b"\x52\x20" + root
    # Minimal one-input transaction spending that output with witness [01, <empty>, control].
    raw = (
        (2).to_bytes(4, "little")
        + b"\x00\x01"
        + b"\x01"
        + b"\x11" * 32
        + b"\x00" * 4
        + b"\x00"
        + b"\xff\xff\xff\xff"
        + b"\x01"
        + (1000).to_bytes(8, "little")
        + b"\x01\x51"
        + b"\x03"
        + b"\x01\x01"
        + b"\x00"
        + bytes([len(control)])
        + control
        + b"\x00" * 4
    )
    tx = Tx.parse(raw)
    info = p2mr.validate_input(tx, 0, [(2000, spk)])
    assert info.script == b""
    with pytest.raises(ValueError, match="script is required"):
        ref.compute_merkle_root(
            [{"script": "", "leafVersion": 0xC0}, {"script": "51", "leafVersion": 0xC0}]
        )


def test_future_leaf_version_succeeds_without_execution():
    script = bytes.fromhex("06424950333431")
    control = bytes([0xFB])
    root = p2mr.tapleaf_hash(script, 0xFA)
    info = p2mr.check_commitment(root, [script, control])
    assert info.leaf_version == 0xFA


def test_unmodelled_opcode_is_reported_not_guessed():
    with pytest.raises(p2mr.Unsupported):
        p2mr.execute_tapscript(b"\x76", [b"\x01"], lambda ht: b"")  # OP_DUP
