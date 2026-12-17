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

## Ten libraries, eleven builds

The CAP-0087 results above use the two core backends. With `--backends all` the
same suite also runs eight more builds (`results/multibackend-x86_64.json`, seed
87, x86_64): 14,064 checks, 128,240 verdicts.

| Backend | Version under test | Language | Wrong verdicts |
| --- | --- | --- | --- |
| `openssl` | OpenSSL 4.0.2 via `cryptography` 50.0.1 | C | 0 |
| `liboqs` | liboqs 0.17.0 via `liboqs-python` 0.17.0 | C | 0 |
| `circl` | Cloudflare CIRCL v1.6.1 | Go | 0 |
| `noble` | @noble/post-quantum 0.8.0 | JavaScript | 0 |
| `rustcrypto` | RustCrypto `ml-dsa` 0.1.3 | Rust | 0 |
| `fips204` | integritychain `fips204` 0.5.1 | Rust | 0 |
| `libcrux` | Cryspen `libcrux-ml-dsa` 0.0.13 | Rust | 0 |
| `dilithium_py` | dilithium-py 1.5.1 | Python | 0 |
| `pqclean` | PQClean portable build via `quantcrypt` 1.0.1 | C | 0 |
| `pqclean_avx2` | PQClean AVX2 build via `quantcrypt` 1.0.1 | C, AVX2 | 130 (F3, F4) |
| `pqcrypto` | pqcrypto 1.0.0 (backbone-ml-dsa 0.2.0) | Rust | 155 (F1, F2) |

**What this shows.** Eight libraries agree with each other and with
FIPS 204 on every verification input. The wrong verdicts are in one maintained wrapper
(F1, F2, reported upstream) and in one archived code base that still installs (F3, F4).

Signatures made by OpenSSL and liboqs (50 per level each) are accepted by every
backend that can express the input, and trap under a different context.

The `quantcrypt` binding exposes only the empty context and refuses empty
messages. Those inputs are recorded as *unsupported* for the two PQClean builds
(13,232 checks each) and are never counted as rejections, so PQClean is judged
on the 832 checks its binding can express.

**F3. PQClean's AVX2 verifier accepts signatures with an oversized `z`.** FIPS 204
Algorithm 8 rejects a signature when the infinity norm of `z` reaches γ1 − β. The
AVX2 `crypto_sign_verify_ctx` in PQClean skips that check ("shortness follows from
unpacking"), which only bounds `z` by γ1. Of the 166 Wycheproof
`InfinityNormViolation` vectors, 127 are accepted, at all three levels; the portable
build of the same library rejects all 166. pq-crystals/dilithium fixed this on
2026-06-03 ([issue #113](https://github.com/pq-crystals/dilithium/issues/113),
commit `d35ba3f`). PQClean was archived on 2026-08-04 at `0586a82` without that
fix, and `quantcrypt` 1.0.1, also archived, still installs from PyPI with the old
code. Neither project accepts issues any more, so there is no upstream to report
this to; it is recorded here.

**F4. PQClean's AVX2 verifier rejects one valid boundary vector.** The Wycheproof
vector flagged `ZeroPublicKey` ("signature that calls use_hint(1, 0)") is valid
and is accepted by every other backend, including PQClean's portable build. The
AVX2 build rejects it at all three levels. Cause not yet isolated.

F3 and F4 show up only on x86_64 with AVX2: on other machines `quantcrypt` falls
back to the portable build and the `pqclean_avx2` backend is not registered.

```bash
pip install -r requirements-extra.txt
(cd backends/circl && go mod tidy && go build -o circl-verify .)
(cd backends/noble && npm ci)
(cd backends/rust && cargo build --release)
python -m cap87.conformance --backends all --out results/multibackend-x86_64.json
```

## Signing

`python -m cap87.signing` runs the Wycheproof ML-DSA sign vectors (432 cases with
a message, C2SP `cb2308fa`) through the nine backends that sign
(`results/signing-x86_64.json`). A deterministic signer must reproduce the
expected signature byte for byte; a hedged signer must produce one the reference
verifier accepts; an invalid input must be refused.

| Backend | Signing mode | Key import | Result |
| --- | --- | --- | --- |
| `noble`, `rustcrypto`, `fips204` | deterministic | seed and expanded key | 432/432 |
| `circl`, `libcrux`, `dilithium_py` | deterministic | seed and expanded key | 426/432 (D1) |
| `openssl` | hedged | seed only | 242/242 |
| `liboqs` | hedged | expanded key only | 184/190 (D1) |
| `pqcrypto` | hedged | expanded key only | 181/190 (D1, F1) |

All six deterministic signers produce byte-identical signatures on every valid
vector, including the rejection-loop boundary cases.

**D1. Out-of-range private keys: a deliberate difference, not a defect.** The six
vectors flagged `InvalidPrivateKey` carry an expanded key whose `s1` or `s2` is
out of range. `noble` and `fips204` refuse them; `rustcrypto` panics in a
deprecated import function that documents this; `circl`, `libcrux`, `liboqs`,
`dilithium_py` and `pqcrypto` sign. FIPS 204 Algorithm 25 leaves the check to the
caller, and CIRCL's maintainers have described their behaviour as a deliberate
choice ([cloudflare/circl#691](https://github.com/cloudflare/circl/issues/691)).
It is listed so that someone moving keys between libraries knows which ones check.

The three other `pqcrypto` misses are F1 again: it refuses to sign with a 255-byte
context.

## SLH-DSA pilot

`python -m cap87.slh_pilot` is a first cross-library run for FIPS 205
(`results/slh-pilot-x86_64.json`, seed 205): liboqs, @noble/post-quantum and the
pure-Python `slh-dsa` 0.2.5 on the six "f" parameter sets. Each library signs
under contexts of 0, 1 and 255 bytes and all three verify the signature and
twelve corrupted variants of it (context, message, single bits, lengths, public
key): 648 checks, 1,944 verdicts, no disagreement. The two deterministic signers
produce byte-identical signatures on all six sets, and all three refuse a
256-byte context.

Wycheproof at `cb2308fa` has no SLH-DSA vectors and no HashML-DSA (pre-hash)
vectors, so for those two areas there is no shared adversarial corpus to run yet.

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
