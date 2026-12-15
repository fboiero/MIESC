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
