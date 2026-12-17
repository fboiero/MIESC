"""Signing conformance: Wycheproof ML-DSA sign vectors run through every backend that signs.

    python -m cap87.signing --backends all --out results/signing-x86_64.json

For a vector marked valid, a deterministic signer must reproduce the expected
signature byte for byte; a hedged signer must produce a signature that the
reference verifier accepts under the vector's public key. For a vector marked
invalid (wrong key length, out-of-range key, context over 255 bytes) every
signer must refuse. Vectors for the internal (mu) interface and for hedged
signing with a fixed rnd are skipped: the public APIs used here do not expose them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
import time
from collections import Counter
from pathlib import Path

from .backends import _dilithium_py, select, signers
from .spec import PARAMS, Unsupported

VECTORS = Path(__file__).resolve().parent.parent / "third_party" / "wycheproof"
SKIP = {"Internal", "Randomized"}


def run(backends: str = "all") -> dict:
    versions = select(backends)
    active = signers()
    h = hashlib.sha256()
    wrong: list[dict] = []
    stats = {n: Counter() for n in active}
    cases = 0
    t0 = time.time()
    for level in PARAMS:
        for kind, fname in (("seed", f"mldsa_{level}_sign_seed_test.json"),
                            ("sk", f"mldsa_{level}_sign_noseed_test.json")):
            doc = json.loads((VECTORS / fname).read_text())
            for g in doc["testGroups"]:
                key = bytes.fromhex(g.get("privateSeed" if kind == "seed" else "privateKey") or "")
                pk = bytes.fromhex(g.get("publicKey") or "")
                for t in g["tests"]:
                    if SKIP & set(t["flags"]) or "msg" not in t:
                        continue
                    cases += 1
                    msg = bytes.fromhex(t["msg"])
                    ctx = bytes.fromhex(t.get("ctx", ""))
                    want = bytes.fromhex(t.get("sig", ""))
                    valid = t["result"] == "valid"
                    h.update(f"{level}|{kind}|{t['tcId']}|".encode())
                    for name, (sign, deterministic) in active.items():
                        try:
                            got = sign(level, kind, key, msg, ctx)
                        except Unsupported:
                            stats[name]["unsupported"] += 1
                            h.update(b"-")
                            continue
                        if not valid:
                            good = got is None
                        elif got is None:
                            good = False
                        elif deterministic:
                            good = got == want
                        else:
                            try:
                                good = bool(_dilithium_py(level, pk, msg, got, ctx))
                            except Exception:  # noqa: BLE001
                                good = False
                        stats[name]["ok" if good else "wrong"] += 1
                        h.update(b"1" if good else b"0")
                        if not good:
                            wrong.append({
                                "backend": name, "level": level, "key": kind, "case": f"tc{t['tcId']}",
                                "flags": t["flags"], "comment": t["comment"],
                                "expected": "signature" if valid else "refusal",
                                "got": "refusal" if got is None else
                                       "signature" if not valid else "different signature",
                                "ctx_len": len(ctx), "msg_len": len(msg),
                            })
    return {
        "suite": "cap87-signing", "machine": platform.machine(),
        "vectors": "C2SP/wycheproof cb2308fa39a7451e03405ef4796d62dc9924d82d",
        "backend_versions": {n: versions[n] for n in active},
        "deterministic": {n: d for n, (_, d) in active.items()},
        "cases": cases, "stats": {n: dict(c) for n, c in stats.items()},
        "wrong": wrong, "digest": h.hexdigest(), "seconds": round(time.time() - t0, 1),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--backends", default="all")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    rep = run(a.backends)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(rep, indent=2) + "\n")
    print(json.dumps({k: rep[k] for k in ("cases", "stats", "digest", "seconds")}, indent=2))
    by = Counter((w["backend"], tuple(w["flags"]), w["expected"], w["got"]) for w in rep["wrong"])
    for k, v in sorted(by.items()):
        print(v, k)
    return 0


if __name__ == "__main__":
    sys.exit(main())
