"""Tests for the CAP-0087 model and the two findings it surfaced."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cap87.backends import BACKENDS, keygen_and_sign
from cap87.spec import MAX_CONTEXT, PARAMS, InvalidInput, accepts, host_verify

ROOT = Path(__file__).resolve().parent.parent
LEVELS = sorted(PARAMS)


@pytest.mark.parametrize("level", LEVELS)
def test_sizes_match_cap87(level):
    p = PARAMS[level]
    pk, sig = keygen_and_sign(level, b"m", b"", "dilithium_py", seed=bytes(48))
    assert (len(pk), len(sig)) == (p.pk_len, p.sig_len)


@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("signer", ["pqcrypto", "dilithium_py"])
def test_cross_implementation(level, signer):
    pk, sig = keygen_and_sign(level, b"soroban", b"ctx", signer, seed=bytes(48))
    for name, b in BACKENDS.items():
        assert accepts(level, pk, b"soroban", sig, b"ctx", b), name
        assert not accepts(level, pk, b"soroban", sig, b"", b), name


@pytest.mark.parametrize("level", LEVELS)
def test_traps_name_the_rule(level):
    p = PARAMS[level]
    pk, sig = keygen_and_sign(level, b"", b"", "dilithium_py", seed=bytes(48))
    b = BACKENDS["dilithium_py"]
    cases = {
        "public_key_length": (pk[:-1], sig, b""),
        "signature_length": (pk, sig + b"\0", b""),
        "context_length": (pk, sig, bytes(MAX_CONTEXT + 1)),
        "verification_failed": (pk, bytes(p.sig_len), b""),
    }
    for reason, (k, s, c) in cases.items():
        with pytest.raises(InvalidInput) as e:
            host_verify(level, k, b"", s, c, b)
        assert e.value.reason == reason


def test_wycheproof_vectors_are_pinned():
    import hashlib
    expected = {
        44: "f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e",
        65: "1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034",
        87: "54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14",
    }
    for level, digest in expected.items():
        data = (ROOT / "third_party/wycheproof" / f"mldsa_{level}_verify_test.json").read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest
        assert json.loads(data)["numberOfTests"] > 0


@pytest.mark.parametrize("level", LEVELS)
def test_wycheproof_reference_backend_is_conformant(level):
    data = json.loads((ROOT / "third_party/wycheproof" / f"mldsa_{level}_verify_test.json").read_text())
    b = BACKENDS["dilithium_py"]
    for g in data["testGroups"]:
        pk = bytes.fromhex(g["publicKey"])
        for t in g["tests"]:
            got = accepts(level, pk, bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]),
                          bytes.fromhex(t.get("ctx", "")), b)
            assert got == (t["result"] == "valid"), t["tcId"]


# --- Finding F1: contexts of 254 and 255 bytes ---------------------------------
# FIPS 204 and CAP-0087 allow contexts of 0..255 bytes. backbone-ml-dsa 0.2.0
# (used by pqcrypto 1.0.0) checks len(0x00 || len(ctx) || ctx) <= 255 in sign()
# and verify_with_prefix(), so contexts of 254 and 255 bytes fail.

@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("n", [MAX_CONTEXT - 1, MAX_CONTEXT])
def test_finding_f1_long_context_refused_by_pqcrypto(level, n):
    ctx = bytes(range(n))
    pk, sig = keygen_and_sign(level, b"stellar", ctx, "dilithium_py", seed=bytes(48))
    assert accepts(level, pk, b"stellar", sig, ctx, BACKENDS["dilithium_py"])
    assert not accepts(level, pk, b"stellar", sig, ctx, BACKENDS["pqcrypto"])
    with pytest.raises(ValueError, match="invalid context length"):
        keygen_and_sign(level, b"stellar", ctx, "pqcrypto")


@pytest.mark.parametrize("level", LEVELS)
def test_finding_f1_boundary_is_253(level):
    ctx = bytes(MAX_CONTEXT - 2)
    pk, sig = keygen_and_sign(level, b"stellar", ctx, "dilithium_py", seed=bytes(48))
    assert accepts(level, pk, b"stellar", sig, ctx, BACKENDS["pqcrypto"])


# --- Finding F2: messages over 1 MiB ---------------------------------------------

def test_finding_f2_message_over_1mib_refused_by_pqcrypto():
    msg = bytes((1 << 20) + 1)
    pk, sig = keygen_and_sign(44, msg, b"", "dilithium_py", seed=bytes(48))
    assert accepts(44, pk, msg, sig, b"", BACKENDS["dilithium_py"])
    assert not accepts(44, pk, msg, sig, b"", BACKENDS["pqcrypto"])


# --- optional backends -------------------------------------------------------

def test_unsupported_is_not_a_verdict():
    from cap87.spec import PARAMS, Unsupported, accepts

    def cannot(level, pk, msg, sig, ctx):
        raise Unsupported("no context in this API")

    p = PARAMS[44]
    assert accepts(44, bytes(p.pk_len), b"m", bytes(p.sig_len), b"x", cannot) is None
    # Length rules still come first: they are the host function's, not the backend's.
    assert accepts(44, bytes(p.pk_len - 1), b"m", bytes(p.sig_len), b"x", cannot) is False


def test_ledger_ignores_unsupported_backends(monkeypatch):
    from cap87 import conformance
    from cap87.spec import PARAMS, Unsupported

    def yes(level, pk, msg, sig, ctx):
        return True

    def cannot(level, pk, msg, sig, ctx):
        raise Unsupported("n/a")

    monkeypatch.setattr(conformance, "BACKENDS", {"a": yes, "b": cannot})
    ledger = conformance.Ledger()
    p = PARAMS[44]
    v = ledger.run("t", "c", 44, bytes(p.pk_len), b"m", bytes(p.sig_len), b"", True)
    assert v == {"a": True, "b": None}
    assert not ledger.disagreements and not ledger.wrong
    assert ledger.unsupported == {"b": 1}


def test_core_selection_is_the_default():
    from cap87.backends import BACKENDS, select

    versions = select("core")
    assert sorted(BACKENDS) == ["dilithium_py", "pqcrypto"] == sorted(versions)


def test_extra_findings_are_classified():
    from cap87.conformance import classify

    wrong = [
        {"backend": "pqclean_avx2", "expected_accept": False, "accepted": True, "level": 44,
         "ctx_len": 0, "msg_len": 47, "flags": ["InfinityNormViolation"]},
        {"backend": "pqclean_avx2", "expected_accept": True, "accepted": False, "level": 44,
         "ctx_len": 0, "msg_len": 11, "flags": ["ValidSignature", "ZeroPublicKey"]},
        {"backend": "openssl", "expected_accept": True, "accepted": False, "level": 44,
         "ctx_len": 0, "msg_len": 1, "flags": []},
    ]
    explained, unexplained = classify(wrong)
    assert set(explained) == {"F3", "F4"}
    assert [w["backend"] for w in unexplained] == ["openssl"]


def test_signing_vectors_are_pinned():
    import hashlib

    from cap87.signing import VECTORS

    for level in (44, 65, 87):
        for kind in ("seed", "noseed"):
            data = (VECTORS / f"mldsa_{level}_sign_{kind}_test.json").read_bytes()
            assert hashlib.sha256(data).hexdigest() == SIGN_VECTOR_SHA256[(level, kind)]


def test_core_signer_reproduces_wycheproof_signatures():
    import json

    from cap87.backends import select, signers
    from cap87.signing import VECTORS

    select("core")
    sign, deterministic = signers()["dilithium_py"]
    assert deterministic
    doc = json.loads((VECTORS / "mldsa_44_sign_seed_test.json").read_text())
    done = 0
    for g in doc["testGroups"]:
        for t in g["tests"]:
            if t["result"] != "valid" or {"Internal", "Randomized"} & set(t["flags"]):
                continue
            got = sign(44, "seed", bytes.fromhex(g["privateSeed"]), bytes.fromhex(t["msg"]),
                       bytes.fromhex(t.get("ctx", "")))
            assert got == bytes.fromhex(t["sig"])
            done += 1
            if done == 5:
                return


SIGN_VECTOR_SHA256 = {
    (44, "seed"): "cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd",
    (44, "noseed"): "82191a3caf22c00a2c0686ca7e29dbf45b91b6d1c361bdd5687fb228d423d442",
    (65, "seed"): "e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0",
    (65, "noseed"): "a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223",
    (87, "seed"): "6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e",
    (87, "noseed"): "911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad",
}
