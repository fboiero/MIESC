# stellar-pq: CAP-0087 ML-DSA conformance suite

First version of `soroban-pq-conformance`. It checks the CAP-0087 rules across independent ML-DSA libraries; it does not yet drive the Soroban host itself.

Independent checks for [CAP-0087](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0087.md),
the Soroban host functions `verify_sig_ml_dsa_{44,65,87}`. This is the start of
work package 1 of the UTN-FRVM proposal *Post-Quantum Account Security for Stellar*.

CAP-0087 fixes the rules (pure ML-DSA per FIPS 204, contexts of 0–255 bytes,
every failure traps with `Crypto/InvalidInput`) but leaves the implementing
library open. The suite states those rules once in `cap87/spec.py` and runs
every input through two ML-DSA implementations that share no code: `pqcrypto`
(Rust) and `dilithium-py` (pure Python). Any input on which they disagree, or
on which either breaks a rule, is reported.

## Results

Full run, seed 87, x86_64 (`results/conformance-x86_64.json`), 13,464 checks per backend:

| Check | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 | Outcome |
| --- | --- | --- | --- | --- |
| Wycheproof verify vectors (C2SP `cb2308fa`) | 180 | 210 | 241 | `dilithium-py` 631/631; `pqcrypto` 628/631 (F1) |
| Cross-implementation signatures, random message and context | 100 | 100 | 100 | all accepted, all trap under another context, except F1 |
| Every context length 0–255 | 256 | 256 | 256 | `pqcrypto` accepts up to 253 bytes (F1) |
| Single-bit corruption of every signature byte | 2,420 | 3,309 | 4,627 | all trap on both |
| Corrupted public key / message | 256 / 100 | 256 / 100 | 256 / 100 | all trap on both |
| Length and boundary cases | 13 | 13 | 13 | as specified, except F1 |

Apart from F1 and F2 the two backends agree on every input. CI runs the full suite on
x86_64 and arm64 and requires the same verdict digest on both.

## Findings

**F1. Contexts of 254 and 255 bytes are refused.** `backbone-ml-dsa` 0.2.0, the
library behind `pqcrypto` 1.0.0, checks the context correctly when building the
domain prefix `0x00 || len(ctx) || ctx`, then checks the length of that prefix
against 255 again inside `sign()` and `verify_with_prefix()`. Signing with a
254- or 255-byte context fails, and valid signatures over such contexts verify as
invalid, including Wycheproof's "longest context" vector at all three levels.
For a Soroban host built on this library, a valid call with a 254- or 255-byte
context would trap, against CAP-0087 and FIPS 204. For HashML-DSA the same check
also counts the OID and hash, so the usable context is shorter still.
Tests: `test_finding_f1_*`. Reported upstream as [backbone-hq/pqcrypto#24](https://github.com/backbone-hq/pqcrypto/issues/24).

**F2. Messages over 1 MiB are refused** by the same library, in signing and in
verification. FIPS 204 sets no such limit. Soroban's object size limits make this
unreachable on-chain today, so it matters for off-chain tooling more than for the host.
Test: `test_finding_f2_*`.

## Cost shape

`python -m cap87.costs` times verification over messages of 0–64 KiB and fits
time = fixed + slope × length (x86_64, `results/costs-x86_64.json`):

| Set | Fixed (µs) | Per KiB (µs) | R² | Fixed vs ML-DSA-44 |
| --- | --- | --- | --- | --- |
| ML-DSA-44 | 102 | 2.9 | 0.975 | 1.0× |
| ML-DSA-65 | 145 | 2.1 | 0.990 | 1.4× |
| ML-DSA-87 | 225 | 2.0 | 0.999 | 2.2× |

This supports CAP-0087's model of verification cost as linear in message plus
context length. Absolute numbers depend on the machine.

## Running

```bash
cd stellar-pq
pip install -r requirements.txt pytest
python -m pytest -q tests                      # 26 tests, ~5 s
python -m cap87.conformance --quick            # ~1 min
python -m cap87.conformance --out results/x.json   # full, ~3 min
python -m cap87.costs
```

## Layout

- `cap87/spec.py` — CAP-0087 rules: sizes, context limit, trap reasons.
- `cap87/backends.py` — the two ML-DSA implementations.
- `cap87/conformance.py` — Wycheproof, differential, boundaries, mutations, context sweep.
- `cap87/costs.py` — verification cost shape.
- `third_party/wycheproof/` — pinned Wycheproof vectors (Apache-2.0).

Licensed under Apache-2.0 (this folder only; the rest of [MIESC](https://github.com/fboiero/MIESC) is AGPL-3.0).
