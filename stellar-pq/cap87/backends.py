"""ML-DSA implementations used as backends.

Core backends (always required; the CAP-0087 results are computed on these):

- `pqcrypto`      compiled Rust extension (PyPI `pqcrypto`, backbone-ml-dsa).
- `dilithium_py`  pure-Python FIPS 204 implementation (PyPI `dilithium-py`).

Extra backends (optional; used when installed, selected with `--backends all`):

- `openssl`  OpenSSL's ML-DSA through pyca/cryptography.
- `liboqs`   Open Quantum Safe liboqs through liboqs-python.
- `circl`    Cloudflare CIRCL (Go) through the helper in `backends/circl`.
- `noble`    @noble/post-quantum (JavaScript) through `backends/noble`.
- `rustcrypto`, `fips204`, `libcrux`  the RustCrypto `ml-dsa`, integritychain
             `fips204` and Cryspen `libcrux-ml-dsa` crates through `backends/rust`.
- `pqclean`       PQClean's portable ("clean") ML-DSA through quantcrypt.
- `pqclean_avx2`  PQClean's AVX2 ML-DSA through quantcrypt (x86_64 only).
                  The quantcrypt binding exposes only the empty context and
                  refuses empty messages, so those inputs are Unsupported.

Agreement between unrelated code bases on every input is evidence that the
rules modelled in `spec.py` are being applied, not one library's quirks.
"""

from __future__ import annotations

import importlib
import os
import shutil
import subprocess
from pathlib import Path

from .spec import Backend, Unsupported

HERE = Path(__file__).resolve().parent.parent


def _pqcrypto(level: int, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    mod = importlib.import_module(f"pqcrypto.sign.ml_dsa_{level}")
    # Returns None on success and raises on failure, like the host function.
    mod.verify(pk, msg, sig, ctx if ctx else None)
    return True


def _dilithium_py(level: int, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    mod = importlib.import_module("dilithium_py.ml_dsa")
    impl = getattr(mod, f"ML_DSA_{level}")
    return bool(impl.verify(pk, msg, sig, ctx=ctx))


def _openssl(level: int, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    mod = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
    key = getattr(mod, f"MLDSA{level}PublicKey").from_public_bytes(pk)
    key.verify(sig, msg, ctx)  # raises InvalidSignature on failure
    return True


def _liboqs(level: int, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    oqs = importlib.import_module("oqs")
    with oqs.Signature(f"ML-DSA-{level}") as v:
        return bool(v.verify_with_ctx_str(msg, sig, ctx, pk))


def _pqclean_variant(variant: str) -> Backend:
    def verify(level: int, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
        if ctx:
            raise Unsupported("quantcrypt exposes only the empty context")
        if not msg:
            raise Unsupported("quantcrypt refuses empty messages")
        dss = importlib.import_module("quantcrypt.dss")
        impl = getattr(dss, f"MLDSA_{level}")(getattr(dss.PQAVariant, variant))
        return bool(impl.verify(pk, msg, sig, raises=False))
    return verify


class _Helper:
    """Long-lived helper process; see backends/circl/main.go for the protocol."""

    def __init__(self, *cmd: str) -> None:
        self.cmd = list(cmd)
        self.proc: subprocess.Popen | None = None

    def __call__(self, level: int, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
        if self.proc is None or self.proc.poll() is not None:
            self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        line = " ".join([str(level)] + [b.hex() or "-" for b in (pk, msg, sig, ctx)])
        self.proc.stdin.write(line.encode() + b"\n")
        self.proc.stdin.flush()
        return self.proc.stdout.readline().strip() == b"1"

    def sign(self, level: int, kind: str, key: bytes, msg: bytes, ctx: bytes) -> bytes | None:
        """Deterministic signature from a seed or an expanded key; None when refused."""
        if self.proc is None or self.proc.poll() is not None:
            self.proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        line = " ".join(["sign", str(level), kind] + [b.hex() or "-" for b in (key, msg, ctx)])
        self.proc.stdin.write(line.encode() + b"\n")
        self.proc.stdin.flush()
        answer = self.proc.stdout.readline().strip()
        return None if answer == b"ERR" else bytes.fromhex(answer.decode())


def _circl_binary() -> str | None:
    for cand in (os.environ.get("CAP87_CIRCL_VERIFY"), HERE / "backends" / "circl" / "circl-verify",
                 shutil.which("circl-verify")):
        if cand and Path(cand).is_file():
            return str(cand)
    return None


CORE: dict[str, Backend] = {
    "pqcrypto": _pqcrypto,
    "dilithium_py": _dilithium_py,
}

# The suite reads this mapping. `select()` replaces its contents.
BACKENDS: dict[str, Backend] = dict(CORE)


def _version(dist: str) -> str:
    from importlib import metadata
    try:
        return metadata.version(dist)
    except metadata.PackageNotFoundError:
        return "unknown"


def extras() -> tuple[dict[str, Backend], dict[str, str]]:
    """Optional backends that are importable here, with the versions under test."""
    found: dict[str, Backend] = {}
    versions: dict[str, str] = {}
    try:
        importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
        from cryptography.hazmat.backends.openssl import backend as ossl
        found["openssl"] = _openssl
        versions["openssl"] = f"{ossl.openssl_version_text()} via cryptography {_version('cryptography')}"
    except Exception:  # noqa: BLE001 - absent or too old
        pass
    try:
        oqs = importlib.import_module("oqs")
        if "ML-DSA-44" in oqs.get_enabled_sig_mechanisms():
            found["liboqs"] = _liboqs
            versions["liboqs"] = f"liboqs {oqs.oqs_version()} via liboqs-python {oqs.oqs_python_version()}"
    except BaseException:  # noqa: BLE001 - liboqs-python exits when the library is missing
        pass
    try:
        dss = importlib.import_module("quantcrypt.dss")
        found["pqclean"] = _pqclean_variant("REF")
        versions["pqclean"] = f"PQClean clean via quantcrypt {_version('quantcrypt')}"
        # quantcrypt silently falls back to the clean build when AVX2 is unavailable.
        if dss.MLDSA_44(dss.PQAVariant.OPT_AMD).variant == dss.PQAVariant.OPT_AMD:
            found["pqclean_avx2"] = _pqclean_variant("OPT_AMD")
            versions["pqclean_avx2"] = f"PQClean avx2 via quantcrypt {_version('quantcrypt')}"
    except Exception:  # noqa: BLE001
        pass
    binary = _circl_binary()
    if binary:
        found["circl"] = _Helper(binary)
        versions["circl"] = "Cloudflare CIRCL v1.6.1 (backends/circl)"
    noble = HERE / "backends" / "noble"
    if (noble / "node_modules" / "@noble" / "post-quantum").is_dir() and shutil.which("node"):
        found["noble"] = _Helper("node", str(noble / "verify.mjs"))
        versions["noble"] = "@noble/post-quantum 0.8.0 (backends/noble)"
    rust = HERE / "backends" / "rust" / "target" / "release" / "cap87-rust-verify"
    if rust.is_file():
        for name, version in (("rustcrypto", "RustCrypto ml-dsa 0.1.3"),
                              ("fips204", "integritychain fips204 0.5.1"),
                              ("libcrux", "Cryspen libcrux-ml-dsa 0.0.13")):
            found[name] = _Helper(str(rust), name)
            versions[name] = f"{version} (backends/rust)"
    return found, versions


def select(names: str) -> dict[str, str]:
    """Set the active backends: "core", "all", or a comma-separated list.

    Returns the version string of every active backend.
    """
    versions = {"pqcrypto": f"pqcrypto {_version('pqcrypto')}",
                "dilithium_py": f"dilithium-py {_version('dilithium-py')}"}
    chosen = dict(CORE)
    if names != "core":
        found, extra_versions = extras()
        versions.update(extra_versions)
        if names == "all":
            chosen.update(found)
        else:
            for n in names.split(","):
                if n in CORE:
                    continue
                if n not in found:
                    raise SystemExit(f"backend not available here: {n}")
                chosen[n] = found[n]
    BACKENDS.clear()
    BACKENDS.update(chosen)
    return {n: versions[n] for n in sorted(chosen)}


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
    if signer == "openssl":
        mod = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
        sk = getattr(mod, f"MLDSA{level}PrivateKey").generate()
        return sk.public_key().public_bytes_raw(), sk.sign(msg, ctx)
    if signer == "liboqs":
        oqs = importlib.import_module("oqs")
        with oqs.Signature(f"ML-DSA-{level}") as s:
            pk = s.generate_keypair()
            return bytes(pk), bytes(s.sign_with_ctx_str(msg, ctx))
    raise ValueError(signer)


# --- signing -----------------------------------------------------------------
#
# A signer takes (level, kind, key, msg, ctx) with kind "seed" (the 32-byte
# FIPS 204 seed) or "sk" (the expanded private key) and returns the signature,
# or None when the library refuses the input. It raises Unsupported when its
# API has no way to take that kind of key.

def _sign_dilithium_py(level: int, kind: str, key: bytes, msg: bytes, ctx: bytes) -> bytes | None:
    impl = getattr(importlib.import_module("dilithium_py.ml_dsa"), f"ML_DSA_{level}")
    try:
        sk = impl.key_derive(key)[1] if kind == "seed" else key
        return impl.sign(sk, msg, ctx=ctx, deterministic=True)
    except Exception:  # noqa: BLE001 - any refusal
        return None


def _sign_openssl(level: int, kind: str, key: bytes, msg: bytes, ctx: bytes) -> bytes | None:
    if kind != "seed":
        raise Unsupported("cryptography imports ML-DSA private keys from the seed only")
    mod = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
    try:
        return getattr(mod, f"MLDSA{level}PrivateKey").from_seed_bytes(key).sign(msg, ctx)
    except Exception:  # noqa: BLE001
        return None


def _sign_liboqs(level: int, kind: str, key: bytes, msg: bytes, ctx: bytes) -> bytes | None:
    if kind != "sk":
        raise Unsupported("liboqs-python has no seed import")
    oqs = importlib.import_module("oqs")
    try:
        with oqs.Signature(f"ML-DSA-{level}", secret_key=key) as s:
            return bytes(s.sign_with_ctx_str(msg, ctx))
    except Exception:  # noqa: BLE001
        return None


def _sign_pqcrypto(level: int, kind: str, key: bytes, msg: bytes, ctx: bytes) -> bytes | None:
    if kind != "sk":
        raise Unsupported("pqcrypto has no seed import")
    mod = importlib.import_module(f"pqcrypto.sign.ml_dsa_{level}")
    try:
        return bytes(mod.sign(key, msg, ctx if ctx else None))
    except Exception:  # noqa: BLE001
        return None


def signers() -> dict[str, tuple[object, bool]]:
    """Active backends that can sign: name -> (signer, deterministic)."""
    out: dict[str, tuple[object, bool]] = {}
    for name, backend in BACKENDS.items():
        if isinstance(backend, _Helper):
            out[name] = (backend.sign, True)
    table = {"dilithium_py": (_sign_dilithium_py, True), "openssl": (_sign_openssl, False),
             "liboqs": (_sign_liboqs, False), "pqcrypto": (_sign_pqcrypto, False)}
    out.update({n: v for n, v in table.items() if n in BACKENDS})
    return dict(sorted(out.items()))
