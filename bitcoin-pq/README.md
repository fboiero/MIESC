# bitcoin-pq: QR-Verify and QR-Audit

Open tooling for Bitcoin's post-quantum transition, developed at UTN-FRVM. MIT licensed
(this directory only; the rest of MIESC stays AGPL-3.0).

| Tool | What it does | Status |
|---|---|---|
| `qrverify` | Independent executable specification of BIP-360 (P2MR) spend validation, plus a conformance run against the official vectors and the BIP's reference implementation | Prototype, all checks passing |
| `qraudit` | Local quantum-exposure audit of a wallet's or custodian's UTXOs, with a migration order | Prototype |

## Why an independent validator

BIP-360's Python reference implementation builds P2MR outputs and control blocks but does
not validate spends. The spending vectors (signed transactions and 11 invalid spends) had no
independent Python checker. `qrverify` is written from the specification text (BIP-360
"Script Validation", BIP-341/342 signature message, BIP-340 Schnorr), not from the
reference code, so agreement between the two is evidence, not an echo.

## Conformance results (BIP-360 v0.13.0, bitcoin/bips `c1adae92`)

`python -m qrverify.conformance --trees 300` (full output in `results/2026-12-14_conformance.json`):

| Check | Result |
|---|---|
| Valid spending vectors: input validates and leaf hash, Merkle root, control block, signature message and sighash all match | 12/12 |
| Invalid spending vectors rejected with the vector's own error | 11/11 |
| Construction vectors: each control block commits to the expected root | 16/16 |
| Differential vs reference implementation on 300 random script trees (depth up to 16, leaf versions 0xC0 and future ones) | 566/566 leaves agree |
| Single-bit flips of every witness element of every valid vector input | 44,232/44,232 rejected |
| Control-block size boundaries (m = 0..129, off-by-one lengths) | 133/133 |

### Finding: empty leaf scripts

The reference implementation refused 171 of the 300 random trees with
`tapleaf_hash: script is required`: it will not build a leaf whose script is empty. The
specification's validation rules set no minimum script size, and an empty tapscript leaf is
spendable with any single truthy stack element (`tests/test_p2mr.py::
test_finding_empty_leaf_script_valid_under_spec_but_refused_by_reference` builds and validates
such a spend). Construction and validation therefore disagree on which trees exist. This is
not a consensus bug, but the BIP should either allow empty leaves in its reference code or
state that wallets must never create them, since such a leaf is anyone-can-spend once the
tree is known. To be reported to the BIP authors.

## Scope and limits

`qrverify` models the P2MR commitment layer completely and a tapscript subset: data pushes,
`OP_0`..`OP_16`, `OP_CHECKSIG` with 32-byte BIP-340 keys, `OP_RETURN`, `OP_SUCCESSx` and
future leaf versions. Any other opcode raises `Unsupported` instead of guessing. The BIP-340
code is verification-only and not constant time. Post-quantum signature opcodes are not yet
modelled; they are the next step, once the signature proposals expected by 31 January 2027 are
published.

## QR-Audit

```bash
python -m qraudit examples/utxos.csv --revealed examples/revealed.txt --json report.json
```

Input is a CSV of `outpoint,value_sats,address_or_script[,label]` and, optionally, a list of
addresses or scripts that have already been spent from. Output classifies each coin as
`structural` (P2PK, bare multisig, P2TR key path), `reuse` (hash-locked but already revealed),
`hidden` (never revealed, or P2MR), `n/a` or `unknown`, and orders migration by exposure and
value. Nothing leaves the machine.

## Running

```bash
cd bitcoin-pq
python -m pytest tests            # 35 tests, under a second
python -m qrverify.conformance    # full run, about 20 s
scripts/refresh_bip360.sh <commit>  # re-vendor the BIP-360 material at another commit
```
