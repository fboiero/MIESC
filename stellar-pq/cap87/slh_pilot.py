"""Pilot: SLH-DSA (FIPS 205) cross-library agreement.

    python -m cap87.slh_pilot --out results/slh-pilot-x86_64.json

Three unrelated implementations: liboqs (C), @noble/post-quantum (JavaScript)
and slh-dsa (pure Python). Each signs; all three verify every signature, then
every corrupted variant. Expected verdicts follow FIPS 205 Algorithms 22-24:
pure SLH-DSA, contexts of 0-255 bytes, fixed signature and key lengths.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import platform
import random
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
SETS = ["sha2_128f", "shake_128f", "sha2_192f", "shake_192f", "sha2_256f", "shake_256f"]
N = {"128": 16, "192": 24, "256": 32}


class Noble:
    def __init__(self) -> None:
        self.p = subprocess.Popen(["node", str(HERE / "backends" / "noble" / "verify.mjs")],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL)

    def ask(self, *fields: str) -> str:
        self.p.stdin.write((" ".join(fields) + "\n").encode())
        self.p.stdin.flush()
        return self.p.stdout.readline().decode().strip()

    @staticmethod
    def hx(b: bytes) -> str:
        return b.hex() or "-"

    def keygen(self, s: str, seed: bytes) -> tuple[bytes, bytes]:
        pk, sk = self.ask("slh-keygen", s, seed.hex()).split()
        return bytes.fromhex(pk), bytes.fromhex(sk)

    def sign(self, s: str, sk: bytes, msg: bytes, ctx: bytes) -> bytes | None:
        a = self.ask("slh-sign", s, sk.hex(), self.hx(msg), self.hx(ctx))
        return None if a == "ERR" else bytes.fromhex(a)

    def verify(self, s: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
        return self.ask("slh-verify", s, self.hx(pk), self.hx(msg), self.hx(sig), self.hx(ctx)) == "1"


def oqs_name(s: str) -> str:
    return "SLH_DSA_PURE_" + s.upper()


def oqs_verify(s: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    oqs = importlib.import_module("oqs")
    try:
        with oqs.Signature(oqs_name(s)) as v:
            return bool(v.verify_with_ctx_str(msg, sig, ctx, pk))
    except Exception:  # noqa: BLE001
        return False


def oqs_sign(s: str, sk: bytes, msg: bytes, ctx: bytes) -> bytes | None:
    oqs = importlib.import_module("oqs")
    try:
        with oqs.Signature(oqs_name(s), secret_key=sk) as v:
            return bytes(v.sign_with_ctx_str(msg, ctx))
    except Exception:  # noqa: BLE001
        return None


def py_verify(s: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    slhdsa = importlib.import_module("slhdsa")
    try:
        key = slhdsa.PublicKey.from_digest(pk, getattr(slhdsa, s))
        return bool(key.verify_pure(msg, sig, ctx))
    except Exception:  # noqa: BLE001
        return False


def py_sign(s: str, sk: bytes, msg: bytes, ctx: bytes) -> bytes | None:
    slhdsa = importlib.import_module("slhdsa")
    try:
        key = slhdsa.SecretKey.from_digest(sk, getattr(slhdsa, s))
        return key.sign_pure(msg, randomize=False, ctx=ctx)
    except Exception:  # noqa: BLE001
        return None


def run(seed: int = 205) -> dict:
    rng = random.Random(seed)
    noble = Noble()
    verifiers = {"liboqs": oqs_verify, "noble": noble.verify, "slhdsa_py": py_verify}
    signers = {"liboqs": oqs_sign, "noble": noble.sign, "slhdsa_py": py_sign}
    h = hashlib.sha256()
    checks = 0
    wrong: list[dict] = []
    notes: list[dict] = []
    per_set = {}
    t0 = time.time()

    def check(s: str, label: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes, expect: bool):
        nonlocal checks
        checks += 1
        v = {n: f(s, pk, msg, sig, ctx) for n, f in verifiers.items()}
        h.update(f"{s}|{label}|".encode() + "".join("1" if v[n] else "0" for n in sorted(v)).encode())
        for n, got in v.items():
            if got != expect:
                wrong.append({"set": s, "case": label, "backend": n, "expected_accept": expect,
                              "ctx_len": len(ctx), "msg_len": len(msg), "sig_len": len(sig)})

    for s in SETS:
        n = N[s.split("_")[1][:3]]
        pk, sk = noble.keygen(s, rng.randbytes(3 * n))
        made = Counter()
        sigs = {}
        for name, sign in signers.items():
            for ctx in (b"", b"\x01", rng.randbytes(255)):
                msg = rng.randbytes(rng.choice([0, 1, 33, 1024]))
                sig = sign(s, sk, msg, ctx)
                if sig is None:
                    wrong.append({"set": s, "case": f"{name}/sign/ctx{len(ctx)}", "backend": name,
                                  "expected_accept": True, "note": "refused to sign"})
                    continue
                made[name] += 1
                sigs.setdefault((msg, ctx), {})[name] = sig
                tag = f"{name}/ctx{len(ctx)}"
                check(s, tag, pk, msg, sig, ctx, True)
                other = ctx + b"\x00" if len(ctx) < 255 else ctx[:-1]
                check(s, tag + "/other-ctx", pk, msg, sig, other, False)
                check(s, tag + "/ctx256", pk, msg, sig, bytes(256), False)
                check(s, tag + "/msg", pk, msg + b"\x00", sig, ctx, False)
                for pos in (0, n, len(sig) // 2, len(sig) - 1):
                    bad = bytearray(sig)
                    bad[pos] ^= 1
                    check(s, f"{tag}/flip{pos}", pk, msg, bytes(bad), ctx, False)
                check(s, tag + "/short", pk, msg, sig[:-1], ctx, False)
                check(s, tag + "/long", pk, msg, sig + b"\x00", ctx, False)
                badpk = bytearray(pk)
                badpk[0] ^= 1
                check(s, tag + "/pk", bytes(badpk), msg, sig, ctx, False)
                check(s, tag + "/pk-short", pk[:-1], msg, sig, ctx, False)
            refused = sign(s, sk, b"m", bytes(256)) is None
            h.update(b"1" if refused else b"0")
            if not refused:
                wrong.append({"set": s, "case": f"{name}/sign/ctx256", "backend": name,
                              "expected_accept": False, "note": "signed with a 256-byte context"})
        # Deterministic signing: noble and slhdsa_py on one input must match byte for byte.
        msg, ctx = b"deterministic", b"ctx"
        a, b = noble.sign(s, sk, msg, ctx), py_sign(s, sk, msg, ctx)
        same = a is not None and a == b
        h.update(b"1" if same else b"0")
        if not same:
            notes.append({"set": s, "note": "deterministic signatures of noble and slhdsa_py differ"})
        per_set[s] = {"signatures": dict(made), "deterministic_match": same}
    return {"suite": "slh-dsa-pilot", "seed": seed, "machine": platform.machine(),
            "backends": sorted(verifiers), "sets": per_set, "checks": checks,
            "verdicts": checks * len(verifiers), "wrong": wrong, "notes": notes,
            "digest": h.hexdigest(), "seconds": round(time.time() - t0, 1)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int, default=205)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    rep = run(a.seed)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(rep, indent=2) + "\n")
    print(json.dumps({k: rep[k] for k in ("checks", "verdicts", "sets", "notes", "seconds", "digest")},
                     indent=2))
    for k, v in sorted(Counter((w["backend"], w["case"].split("/", 1)[-1], w["expected_accept"])
                               for w in rep["wrong"]).items()):
        print(v, k)
    return 0


if __name__ == "__main__":
    sys.exit(main())
