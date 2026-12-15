"""CAP-0087 conformance and differential suite.

Runs the ML-DSA host-function rules in `spec.py` over two independent
backends and checks five things:

1. wycheproof   - every Wycheproof ML-DSA verify vector (C2SP, pinned) gives
                  the expected accept/trap on every backend.
2. differential - signatures made by each implementation, over random
                  messages and contexts of 0..255 bytes, are accepted by every
                  backend; the same signature under another context traps.
3. boundaries   - lengths one byte off, context of 256 bytes, empty message,
                  empty versus 255-byte context.
4. mutations    - every single-byte corruption of a valid signature, and
                  sampled corruptions of key and message, trap on every backend.
5. agreement    - no input on which the backends disagree.

The report's `digest` hashes every verdict in order, so two runs (for
example x86_64 and arm64 in CI) can be compared for determinism.

Usage: python -m cap87.conformance [--quick] [--seed N] [--out results/x.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

from .backends import BACKENDS, keygen_and_sign
from .spec import MAX_CONTEXT, PARAMS, accepts

HERE = Path(__file__).resolve().parent.parent
WYCHEPROOF = HERE / "third_party" / "wycheproof"
WYCHEPROOF_COMMIT = "cb2308fa39a7451e03405ef4796d62dc9924d82d"


class Ledger:
    """Records every verdict, per backend, and every disagreement."""

    def __init__(self) -> None:
        self.h = hashlib.sha256()
        self.checks = 0
        self.disagreements: list[dict] = []
        self.wrong: list[dict] = []

    def run(self, section: str, label: str, level: int, pk: bytes, msg: bytes,
            sig: bytes, ctx: bytes, expect: bool) -> dict[str, bool]:
        verdicts = {n: accepts(level, pk, msg, sig, ctx, f) for n, f in BACKENDS.items()}
        self.checks += 1
        self.h.update(f"{section}|{label}|{level}|".encode())
        self.h.update("".join("1" if verdicts[n] else "0" for n in sorted(verdicts)).encode())
        if len(set(verdicts.values())) > 1:
            self.disagreements.append({"section": section, "case": label, "level": level,
                                       "verdicts": verdicts})
        for n, v in verdicts.items():
            if v != expect:
                self.wrong.append({"section": section, "case": label, "level": level,
                                   "backend": n, "expected_accept": expect, "accepted": v,
                                   "ctx_len": len(ctx), "msg_len": len(msg)})
        return verdicts


def wycheproof(ledger: Ledger) -> dict:
    out = {}
    for level in PARAMS:
        data = json.loads((WYCHEPROOF / f"mldsa_{level}_verify_test.json").read_text())
        by_flag: dict[str, Counter] = defaultdict(Counter)
        n = 0
        for group in data["testGroups"]:
            pk = bytes.fromhex(group["publicKey"])
            for t in group["tests"]:
                msg = bytes.fromhex(t["msg"])
                sig = bytes.fromhex(t["sig"])
                ctx = bytes.fromhex(t.get("ctx", ""))
                expect = t["result"] == "valid"
                before = len(ledger.wrong)
                ledger.run("wycheproof", f"tc{t['tcId']}", level, pk, msg, sig, ctx, expect)
                ok = len(ledger.wrong) == before
                for flag in t["flags"] or ["(none)"]:
                    by_flag[flag]["pass" if ok else "fail"] += 1
                n += 1
        out[f"ML-DSA-{level}"] = {
            "vectors": n,
            "valid": sum(t["result"] == "valid" for g in data["testGroups"] for t in g["tests"]),
            "by_flag": {k: dict(v) for k, v in sorted(by_flag.items())},
        }
    return out


def _ctx_len(rng: random.Random) -> int:
    return rng.choice([0, 0, 1, MAX_CONTEXT, rng.randrange(0, MAX_CONTEXT + 1)])


def differential(ledger: Ledger, rng: random.Random, per_level: int) -> dict:
    out = {}
    for level in PARAMS:
        made = Counter()
        refusals = Counter()
        for i in range(per_level):
            signer = "pqcrypto" if i % 2 == 0 else "dilithium_py"
            msg = rng.randbytes(rng.choice([0, 1, 32, rng.randrange(0, 4097)]))
            ctx = rng.randbytes(_ctx_len(rng))
            seed = rng.randbytes(48)
            try:
                pk, sig = keygen_and_sign(level, msg, ctx, signer, seed=seed)
            except ValueError:
                # The signer refused a valid input (see findings); sign with the other one.
                refusals[signer] += 1
                signer = "dilithium_py"
                pk, sig = keygen_and_sign(level, msg, ctx, signer, seed=seed)
            ledger.run("differential", f"{signer}#{i}", level, pk, msg, sig, ctx, True)
            other = ctx + b"\x00" if len(ctx) < MAX_CONTEXT else ctx[:-1]
            ledger.run("differential", f"{signer}#{i}/ctx", level, pk, msg, sig, other, False)
            made[signer] += 1
        out[f"ML-DSA-{level}"] = {"signatures": sum(made.values()), "by_signer": dict(made),
                                  "signer_refusals": dict(refusals)}
    return out


def boundaries(ledger: Ledger, rng: random.Random) -> dict:
    out = {}
    for level, p in PARAMS.items():
        msg = rng.randbytes(64)
        cases = 0
        for ctx_len in (0, 1, MAX_CONTEXT - 2, MAX_CONTEXT - 1, MAX_CONTEXT):
            ctx = rng.randbytes(ctx_len)
            pk, sig = keygen_and_sign(level, msg, ctx, "dilithium_py", seed=rng.randbytes(48))
            ledger.run("boundaries", f"ctx{ctx_len}", level, pk, msg, sig, ctx, True)
            cases += 1
        pk, sig = keygen_and_sign(level, b"", b"")
        ledger.run("boundaries", "empty-msg", level, pk, b"", sig, b"", True)
        ledger.run("boundaries", "ctx256", level, pk, b"", sig, bytes(MAX_CONTEXT + 1), False)
        ledger.run("boundaries", "pk-1", level, pk[:-1], b"", sig, b"", False)
        ledger.run("boundaries", "pk+1", level, pk + b"\x00", b"", sig, b"", False)
        ledger.run("boundaries", "sig-1", level, pk, b"", sig[:-1], b"", False)
        ledger.run("boundaries", "sig+1", level, pk, b"", sig + b"\x00", b"", False)
        ledger.run("boundaries", "zero-pk", level, bytes(p.pk_len), b"", sig, b"", False)
        ledger.run("boundaries", "zero-sig", level, pk, b"", bytes(p.sig_len), b"", False)
        cases += 8 + 2
        out[f"ML-DSA-{level}"] = cases
    return out


def context_sweep(ledger: Ledger, rng: random.Random) -> dict:
    """Every context length 0..255 per level; reports the largest each backend accepts."""
    out = {}
    for level in PARAMS:
        pk, _ = keygen_and_sign(level, b"", b"", "dilithium_py", seed=rng.randbytes(48))
        accepted: dict[str, list[int]] = defaultdict(list)
        for n in range(MAX_CONTEXT + 1):
            ctx = rng.randbytes(n)
            pk, sig = keygen_and_sign(level, b"stellar", ctx, "dilithium_py", seed=rng.randbytes(48))
            v = ledger.run("context_sweep", f"ctx{n}", level, pk, b"stellar", sig, ctx, True)
            for b, ok in v.items():
                if ok:
                    accepted[b].append(n)
        out[f"ML-DSA-{level}"] = {b: {"accepted": len(a), "max_context": max(a) if a else None}
                                  for b, a in sorted(accepted.items())}
    return out


def message_size(ledger: Ledger, rng: random.Random) -> dict:
    """Messages at and just over 1 MiB. FIPS 204 sets no message-size limit."""
    out = {}
    level = 44
    for n in ((1 << 20), (1 << 20) + 1):
        msg = rng.randbytes(n)
        pk, sig = keygen_and_sign(level, msg, b"", "dilithium_py", seed=rng.randbytes(48))
        out[str(n)] = ledger.run("message_size", f"msg{n}", level, pk, msg, sig, b"", True)
    return {f"ML-DSA-{level}": out}


def mutations(ledger: Ledger, rng: random.Random, quick: bool) -> dict:
    out = {}
    for level, p in PARAMS.items():
        msg = rng.randbytes(100)
        ctx = rng.randbytes(16)
        pk, sig = keygen_and_sign(level, msg, ctx)
        positions = range(p.sig_len) if not quick else rng.sample(range(p.sig_len), 64)
        n_sig = 0
        for i in positions:
            bad = bytearray(sig)
            bad[i] ^= 1 << rng.randrange(8)
            ledger.run("mutations", f"sig[{i}]", level, pk, msg, bytes(bad), ctx, False)
            n_sig += 1
        n_pk = 0
        for i in rng.sample(range(p.pk_len), 16 if quick else 256):
            bad = bytearray(pk)
            bad[i] ^= 1 << rng.randrange(8)
            ledger.run("mutations", f"pk[{i}]", level, bytes(bad), msg, sig, ctx, False)
            n_pk += 1
        n_msg = 0
        for i in rng.sample(range(len(msg)), 16 if quick else 100):
            bad = bytearray(msg)
            bad[i] ^= 1 << rng.randrange(8)
            ledger.run("mutations", f"msg[{i}]", level, pk, bytes(bad), sig, ctx, False)
            n_msg += 1
        out[f"ML-DSA-{level}"] = {"signature": n_sig, "public_key": n_pk, "message": n_msg}
    return out


KNOWN_FINDINGS = {
    "F1": "pqcrypto 1.0.0 (backbone-ml-dsa 0.2.0) refuses contexts of 254 and 255 bytes: "
          "it checks the 2-byte domain prefix plus context against 255",
    "F2": "pqcrypto 1.0.0 (backbone-ml-dsa 0.2.0) refuses messages over 1 MiB, "
          "a limit FIPS 204 does not set",
}


def _finding(w: dict) -> str | None:
    if w["backend"] != "pqcrypto" or not w["expected_accept"]:
        return None
    if w["ctx_len"] in (MAX_CONTEXT - 1, MAX_CONTEXT):
        return "F1"
    if w["msg_len"] > (1 << 20):
        return "F2"
    return None


def classify(wrong: list[dict]) -> tuple[dict, list[dict]]:
    explained: dict[str, dict] = {}
    unexplained = []
    for w in wrong:
        f = _finding(w)
        if f is None:
            unexplained.append(w)
            continue
        e = explained.setdefault(f, {"summary": KNOWN_FINDINGS[f], "cases": 0, "levels": set()})
        e["cases"] += 1
        e["levels"].add(w["level"])
    for e in explained.values():
        e["levels"] = sorted(e["levels"])
    return explained, unexplained


def run(quick: bool = False, seed: int = 87) -> dict:
    rng = random.Random(seed)
    ledger = Ledger()
    t0 = time.time()
    report = {
        "cap": "CAP-0087",
        "wycheproof_commit": WYCHEPROOF_COMMIT,
        "seed": seed,
        "quick": quick,
        "backends": sorted(BACKENDS),
        "platform": {"machine": platform.machine(), "python": platform.python_version(),
                     "system": platform.system()},
        "wycheproof": wycheproof(ledger),
        "differential": differential(ledger, rng, 10 if quick else 100),
        "boundaries": boundaries(ledger, rng),
        "mutations": mutations(ledger, rng, quick),
        "context_sweep": context_sweep(ledger, rng),
        "message_size": message_size(ledger, rng),
    }
    report["checks"] = ledger.checks
    report["disagreements"] = ledger.disagreements
    report["wrong_verdicts"] = ledger.wrong
    report["digest"] = ledger.h.hexdigest()
    report["seconds"] = round(time.time() - t0, 1)
    explained, unexplained = classify(ledger.wrong)
    report["findings"] = explained
    report["unexplained"] = unexplained
    report["ok"] = not unexplained
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--seed", type=int, default=87)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    rep = run(a.quick, a.seed)
    text = json.dumps(rep, indent=2)
    if a.out:
        os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
        Path(a.out).write_text(text + "\n")
    summary = {k: rep[k] for k in ("checks", "seconds", "ok", "digest")}
    summary["disagreements"] = len(rep["disagreements"])
    summary["wrong_verdicts"] = len(rep["wrong_verdicts"])
    summary["findings"] = {k: v["cases"] for k, v in rep["findings"].items()}
    summary["unexplained"] = len(rep["unexplained"])
    print(json.dumps(summary, indent=2))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
