"""Model of the CAP-0087 ML-DSA host functions.

CAP-0087 adds three Soroban host functions to the crypto module:

    verify_sig_ml_dsa_44(public_key, msg, signature, context) -> Void
    verify_sig_ml_dsa_65(public_key, msg, signature, context) -> Void
    verify_sig_ml_dsa_87(public_key, msg, signature, context) -> Void

They implement pure ML-DSA (FIPS 204, ML-DSA.Verify, Algorithm 3), with a
context string of 0..255 bytes. They do not return a boolean: every failure
(wrong length, oversized context, malformed hint, out-of-range z, failed
verification) traps with Crypto/InvalidInput.

This module states those rules once, independent of any ML-DSA library, and
runs a pluggable backend for the arithmetic. The conformance suite runs the
same inputs through several backends and requires them to agree.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

MAX_CONTEXT = 255


@dataclass(frozen=True)
class ParamSet:
    name: str
    host_function: str
    pk_len: int
    sig_len: int
    nist_category: int


PARAMS: dict[int, ParamSet] = {
    44: ParamSet("ML-DSA-44", "verify_sig_ml_dsa_44", 1312, 2420, 2),
    65: ParamSet("ML-DSA-65", "verify_sig_ml_dsa_65", 1952, 3309, 3),
    87: ParamSet("ML-DSA-87", "verify_sig_ml_dsa_87", 2592, 4627, 5),
}


class InvalidInput(Exception):
    """Models the Crypto/InvalidInput trap. `reason` says which rule fired."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Unsupported(Exception):
    """A backend cannot express this input through its public API.

    Example: a binding that exposes only the empty context string. This is not
    a verdict: the suite records it as "not run" for that backend, never as a
    rejection.
    """


# A backend returns True when the signature verifies and False otherwise.
# It may also raise; any exception other than Unsupported is treated as a
# verification failure.
Backend = Callable[[int, bytes, bytes, bytes, bytes], bool]


def host_verify(level: int, public_key: bytes, msg: bytes, signature: bytes,
                context: bytes, backend: Backend) -> None:
    """Apply CAP-0087 semantics: return None on success, raise InvalidInput otherwise."""
    if level not in PARAMS:
        raise ValueError(f"unknown ML-DSA level {level}")
    p = PARAMS[level]
    if len(public_key) != p.pk_len:
        raise InvalidInput("public_key_length")
    if len(signature) != p.sig_len:
        raise InvalidInput("signature_length")
    if len(context) > MAX_CONTEXT:
        raise InvalidInput("context_length")
    try:
        ok = backend(level, public_key, msg, signature, context)
    except Unsupported:
        raise
    except Exception:  # noqa: BLE001 - every backend failure is a trap
        ok = False
    if not ok:
        raise InvalidInput("verification_failed")


def accepts(level: int, public_key: bytes, msg: bytes, signature: bytes,
            context: bytes, backend: Backend) -> bool | None:
    """True = accepted, False = trapped, None = the backend cannot express the input."""
    try:
        host_verify(level, public_key, msg, signature, context, backend)
        return True
    except InvalidInput:
        return False
    except Unsupported:
        return None
