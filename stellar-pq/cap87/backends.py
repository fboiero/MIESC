"""Independent ML-DSA implementations used as backends.

- `pqcrypto`: compiled Rust extension (PyPI `pqcrypto`).
- `dilithium_py`: pure-Python FIPS 204 implementation (PyPI `dilithium-py`).

They share no code, so agreement between them on every input is evidence
that the rules modelled in `spec.py` are being applied, not one library's quirks.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable

from .spec import Backend


def _pqcrypto(level: int, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    mod = importlib.import_module(f"pqcrypto.sign.ml_dsa_{level}")
    # Returns None on success and raises on failure, like the host function.
    mod.verify(pk, msg, sig, ctx if ctx else None)
    return True


def _dilithium_py(level: int, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    mod = importlib.import_module("dilithium_py.ml_dsa")
    impl = getattr(mod, f"ML_DSA_{level}")
    return bool(impl.verify(pk, msg, sig, ctx=ctx))


BACKENDS: dict[str, Backend] = {
    "pqcrypto": _pqcrypto,
    "dilithium_py": _dilithium_py,
}


def keygen_and_sign(level: int, msg: bytes, ctx: bytes, signer: str = "pqcrypto",
                    seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Produce (public_key, signature) with the named implementation."""
    if signer == "pqcrypto":
        mod = importlib.import_module(f"pqcrypto.sign.ml_dsa_{level}")
        pk, sk = mod.keygen()
        sig = mod.sign(sk, msg, ctx if ctx else None)
        return bytes(pk), bytes(sig)
    if signer == "dilithium_py":
        mod = importlib.import_module("dilithium_py.ml_dsa")
        impl = getattr(mod, f"ML_DSA_{level}")
        if seed is not None:
            impl.set_drbg_seed(seed)
        pk, sk = impl.keygen()
        sig = impl.sign(sk, msg, ctx=ctx, deterministic=True)
        return pk, sig
    raise ValueError(signer)


def available() -> dict[str, Callable]:
    out = {}
    for name, fn in BACKENDS.items():
        try:
            fn(44, b"\0" * 1312, b"", b"\0" * 2420, b"")
        except Exception:  # noqa: BLE001
            pass
        out[name] = fn
    return out
