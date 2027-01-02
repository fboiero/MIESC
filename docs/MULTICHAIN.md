# Multi-Chain Support

MIESC provides production security analysis for **EVM chains**. Support for other platforms
is on the **roadmap**: experimental adapter code exists but is not production-validated.

## Support Levels

| Level | Description |
|-------|-------------|
| ✅ **Production** | Full 9-layer analysis with 35 analysis modules. Recommended for audits. |
| 🧪 **Beta** | Adapter registered and routed by `miesc scan`, detection validated by tests on labeled fixtures, but not benchmarked on real-world programs. Findings are low/medium confidence; review manually. |
| 🧪 **Experimental** | A real external analyzer is integrated (not just patterns), but recall/precision are not yet benchmark-validated. Useful for review; not a production guarantee. |
| 🛣️ **Roadmap** | Experimental adapter code (pattern-based). Planned, NOT production-validated — not for security decisions yet. |

## EVM Chains (Production)

**Status:** ✅ Production Ready

Supported networks: Ethereum, Polygon, BSC, Arbitrum, Optimism, Avalanche, and all EVM-compatible chains.

### Languages
- Solidity (0.4.x - 0.8.x)
- Vyper

### Capabilities
- **50 integrated tools** across 9 defense layers
- Full symbolic execution (Mythril, Manticore, Halmos)
- Formal verification (Certora, SMTChecker)
- Fuzzing (Echidna, Medusa, Foundry)
- AI/ML analysis (SmartLLM, GPTScan, DA-GNN)
- DeFi-specific patterns (20+ attack categories)
- RAG-enhanced analysis with 32+ SWC entries

### Usage
```bash
miesc scan contract.sol                    # Quick scan
miesc audit full contract.sol              # Full 9-layer audit
miesc audit batch ./contracts -p thorough  # Batch audit
```

---

## Polkadot (Experimental)

**Status:** 🧪 Experimental — PolkaVM / `pallet-revive`, via Slither / Aderyn / Solhint plus built-in `polkavm_diff` (class-B heuristics) and `polkavm_resolc` (class-A, runs the compiler)

Polkadot has three distinct smart-contract models; MIESC covers them as follows:

- **EVM parachains (Moonbeam, Astar EVM)** — standard EVM via Frontier / `pallet-evm`.
  **Already covered** by MIESC's production EVM analysis; nothing new is needed.
- **PolkaVM / `pallet-revive`** — Solidity compiled with `resolc` to PolkaVM (RISC-V), run on
  Asset Hub. **This experimental support.** Run it with `--target polkavm`.
- **ink!** (Rust → WASM on `pallet-contracts`) — the language was discontinued (Jan 2026);
  tracked as secondary future work.

### What `--target polkavm` does

Routes a Solidity contract to the Solidity **source-level** tools (Slither, Aderyn, Solhint) plus
the two built-in PolkaVM adapters — **`polkavm_diff`** (class-B heuristics) and **`polkavm_resolc`**
(class-A, runs `resolc`) — and **skips** EVM bytecode / symbolic / fuzzing tools — the compiled
target is RISC-V, not EVM, so EVM-bytecode tools do not apply. Without the flag, the EVM path is
unchanged.

### PolkaVM "difference-with-EVM" checks

`polkavm_diff` flags code that compiles and is correct on the EVM but is insecure or behaves
differently on PolkaVM (silent runtime differences, per the revive compiler book):

- Unlimited-gas external call — no 63/64 gas rule on PolkaVM → DoS vector
- Unbounded memory — fixed 128kb buffer → runtime trap (OutOfBound)
- `CREATE2` / `creationCode` — address derived from code hash, EVM precomputation breaks
- `block.prevrandao` / `difficulty` — a constant on PolkaVM → predictable randomness
- via-ir constructor init-order — base constructors run before derived state-var initializers
- `selfdestruct` — compiles under `resolc` (verified); flagged because its runtime behaviour on `pallet-revive` may differ from the EVM (runtime semantics not independently confirmed)

### PolkaVM compile-compatibility checks (class A)

`polkavm_resolc` runs `resolc` and reports opcodes the compiler **rejects** at its LLVM-IR phase
(measured: `EXTCODECOPY`, `BLOBHASH`; `PC` is rejected earlier by `solc`, so it is an honest error,
not a finding) as `polkavm-unsupported-opcode` findings (High, confidence 0.99) — authoritative
deployability blockers, since the compiler itself is the oracle. A clean compile (exit 0) yields no
finding; any non-rejection compile failure is an honest error, never a false "clean" (and the `npx`
wrapper rejects relative imports, so multi-file contracts are not reliably supported). The adapter is
skipped where `resolc` is unresolvable (PATH-only availability probe: `resolc`, else `node` + `npx` +
`solc`; it never downloads during the probe).

### Usage

```bash
miesc scan contract.sol --target polkavm
miesc scan contracts/ --target polkavm --recursive
```

### Limitations

- **No PolkaVM (RISC-V) bytecode analysis.** Class-B is source-level heuristics; class-A uses the
  compiler's own rejection (compile-time), not analysis of the produced `.polkavm` blob.
- `pallet-revive` is itself experimental upstream (breaking changes).
- No recall/precision benchmark yet — not for production security decisions.
- See [`docs/guides/POLKADOT.md`](./guides/POLKADOT.md) for setup and details.

---

## Cairo / Starknet (Experimental)

**Status:** 🧪 Experimental — Caracal integrated (not a pattern-only roadmap entry)

MIESC runs **Caracal** (Trail of Bits' Sierra-level static analyzer for Starknet,
AGPL-3.0) as a first-class adapter, and correlates its findings with a built-in
pattern analyzer. Caracal is pinned to a Cairo-2.20 fork so it analyzes current
Cairo; see [`docs/guides/CAIRO.md`](./guides/CAIRO.md) for setup and usage.

### Languages
- Cairo 1.x / 2.x (Starknet), up to Cairo **2.20** (the pinned Caracal front-end)

### Tools
- **Caracal** (external, semantic): compiles Cairo → Sierra and runs ~20 detectors.
- **Built-in pattern analyzer** (`cairo`): low-confidence heuristic, used as a
  correlation pair — when both agree on a class, confidence is raised.

### Detected vulnerabilities (Caracal detector families)
- Reentrancy (reentrancy, read-only, benign, events)
- `tx-origin` / caller-based authorization
- Controlled class hash: library-call, deploy, replace-class; unprotected upgrade
- L1↔L2 messaging: unchecked `#[l1_handler]` sender, controlled L1 message
- `felt252` unsafe arithmetic
- Unchecked ERC-20 transfer / unused return
- Array misuse (use-after-pop-front), unused events/arguments

### Usage
```bash
miesc scan contract.cairo            # a loose .cairo file
miesc scan path/to/scarb_project     # a Scarb project (directory with Scarb.toml)
miesc doctor                         # shows Caracal/Scarb status + versions
```

### Install
```bash
cargo install --git https://github.com/adrienlacombe/caracal --profile release  # needs rustc >= 1.94
```
`scripts/bootstrap_researcher_tools.sh` installs it automatically (gated on the
Rust toolchain). Scarb is only needed for Scarb *projects* and any 2.x works
(Caracal's bundled compiler does the compiling; local Scarb only supplies metadata).

### Limitations
- **No recall/precision numbers yet** — a labelled Cairo benchmark is future work
  (grant milestone M2). Do not cite detection rates for Cairo.
- Caracal is a maintained fork of an upstream that is no longer active; it is
  capped at the pinned Cairo version (2.20).
- No symbolic execution or formal verification for Cairo.
- The pattern analyzer is a low-confidence heuristic (use `--min-confidence 0.5`
  for high-signal only).
- Some detectors do not apply: `dead-code` is inert on Cairo 2.x (the compiler
  strips unreachable code before Sierra) and `unenforced-view` is Cairo-1 only.
- **Honest errors:** when Caracal fails to compile/run, the result is reported as
  an error — never a silent "0 findings / clean".

---

## Solana (Beta)

**Status:** 🧪 Beta — Radar (external, AST-based) + built-in pattern analyzer,
routed by `miesc scan`. Detection is validated on the
sealevel-attacks fixture corpus (7/7 seeded classes, 0 findings on the clean set), but
not yet benchmarked on real programs. Findings carry `metadata.maturity = "beta"`.

### Languages
- Rust with the Anchor framework
- Native Solana programs (`solana_program`)

### Tools
| Tool | Kind | Notes |
|------|------|-------|
| `radar` | External, AST-based ([Auditware Radar](https://github.com/auditware/radar), GPL-3.0) | Runs as a Docker stack through the `radar` wrapper. Resolved from `RADAR_BIN`, `~/.radar/radar`, then `PATH`. Needs a running Docker daemon. |
| `solana` | Built-in pattern analyzer | Pure Python, always available. Low-confidence correlation pair for Radar. |

Both tools tag each finding with a fine-grained `solana_class` (missing signer,
missing owner, arbitrary CPI, bump canonicalization, type cosplay, insecure
closing, arithmetic, ...). When **both** flag the same class in the same file, the
finding is marked `cross_tool_corroborated` and its confidence rises by 0.15.

### Detected Vulnerabilities (pattern analyzer)
Each pattern uses a disproving control as a suppressor, so correct Anchor code
stays quiet:
- **Missing signer** on a handler whose accounts struct has mutable accounts and no `Signer`.
- **Missing owner check** — raw account data read (`.data.borrow()`, `unpack`) with no
  check of the owning program anywhere in the file.
- **Arbitrary CPI** — `invoke`/`invoke_signed` when no target is typed `Program<'info, _>`
  and no key is checked with `require_keys_eq!`.
- **Non-canonical PDA** — `create_program_address` instead of `find_program_address`.
- **Type cosplay** — `try_from_slice`/`deserialize` on raw bytes with no discriminator check.
- **Insecure closing** — lamports zeroed by hand with no `close =`, data wipe or
  closed-account discriminator.
- **Unchecked arithmetic** on a financial value, unless `checked_/saturating_/wrapping_`
  is on the line.
- **Manual lamport mutation** with no signer visible in the file.
- **Unchecked account** — `UncheckedAccount`/`AccountInfo` with no
  `owner`/`address`/`has_one`/`seeds`/`constraint`.

See [`docs/guides/SOLANA.md`](./guides/SOLANA.md) for inputs, tools, output and limitations.

### Usage
```bash
miesc scan programs/my_program            # an Anchor project (Anchor.toml) or a directory of .rs
miesc scan programs/my_program/src/lib.rs # a single Anchor/Solana file
miesc doctor                              # shows Radar / Docker status
miesc analyze program.rs --chain solana   # pattern analyzer only (legacy path)
```

A directory that also contains `.sol` files stays on the EVM path. Build output
and tests (`target/`, `tests/`, `.anchor/`, `node_modules/`) are not scanned.

### Fixtures and measurements
`examples/contracts/solana/` holds seven vulnerable programs, one seeded class each
(labels in `labels.json`, classes from
[sealevel-attacks](https://github.com/coral-xyz/sealevel-attacks)), and their seven
fixed counterparts. Measured 2026-12-02 with the pattern analyzer alone: **7/7
seeded classes found, 0 findings on the clean set** (15 findings on the vulnerable
set, 8 of them generic "unchecked account" signals). Radar has not been run against
this corpus yet (no Docker stack in the test environment); its adapter is tested
against a fixture built from Radar's JSON output schema.

### Limitations
- No symbolic execution or formal verification.
- The pattern analyzer has no full Anchor parse: macro-generated code, validations
  split across many lines and cross-file flows can cause misses.
- The fixture corpus is small and hand-written; it shows each check fires and stays
  quiet on the fix, not recall/precision on real programs.
- **Honest errors:** when Radar is missing, Docker is down or Radar exits with an
  error, the scan says so — a "0 findings" result from the pattern analyzer alone is
  never presented as "clean".

---

## NEAR Protocol (Roadmap)

**Status:** 🛣️ Roadmap - Experimental (pattern detection only)

### Languages
- Rust with near-sdk

### Detected Vulnerabilities
- Reentrancy via callbacks
- Improper access control
- Panic in callbacks
- Storage key collision
- Serde vulnerabilities
- Missing predecessor check
- Unchecked promise results

### Usage
```bash
miesc scan contract.rs --chain near
```

---

## Move (Sui/Aptos)

**Status:** Sui: Experimental (incident-derived detectors, real-world evaluated). Aptos: 🛣️ Roadmap (pattern detection only)

### Languages
- Move language

### Detected Vulnerabilities
- Object ownership issues (Sui)
- Capability leaks
- Flash loan vulnerabilities
- Unchecked arithmetic
- Reentrancy patterns
- Missing access control
- Timestamp dependencies

See [`docs/guides/MOVE.md`](./guides/MOVE.md) for setup, scope and limitations.

### Usage
```bash
miesc scan module.move --chain sui
miesc scan module.move --chain aptos
```

### Incident-derived Sui detectors

Checked on vulnerable/patched Sui-framework PoCs in `benchmarks/datasets/sui-move-poc/`
(Move tests run with `sui move test` in the optional `sui-move.yml` workflow) and on real
code pinned in `benchmarks/ground_truth/sui_move_realworld.json`.

| Pattern | Severity | Incident | What it flags |
|---|---|---|---|
| `shift_overflow_guard_mask` | High | Cetus, May 2025 | Shift guard bounded by `0xff..ff << k` instead of `2^(bits-k)`; Move does not abort on `<<` overflow |
| `shift_overflow_guard_off_by_one` | High | Cetus first patch | Guard `n > 2^k` where `n >= 2^k` is needed before `n << (bits-k)` |
| `public_flash_loan_without_receipt` | High | Nemo, Sep 2025 | Plain-`public` flash function returning no hot-potato receipt (receipts resolved across the package) |
| `droppable_flash_receipt` | High | — | Receipt/loan struct with `drop` (events with `copy` and field-less witnesses excluded) |
| `mutating_query` | Medium | Nemo, Sep 2025 | `get_*`/`query_*`/`preview_*` function writing through a `&mut` parameter |
| `capability_minted_publicly` | High | — | Public function packing a privileged `*Cap` without holding a capability or witness (skips `init`, `#[test_only]`, owner caps for a new object) |

Retired after the real-world run, because every hit on audited code was intended behaviour:
`unchecked_left_shift`, `abort_code`, `public_cap_param`, `mutable_cap_ref` (taking `&Cap`
is Sui access control), and the Move `unchecked_add` report (Move aborts on `+ - *` overflow).

Real-world results: integer-mate deployed version and first patch detected, later versions
clean; 0 findings / 300 files on the tuning repos; 1 finding / 602 files on the held-out set
scanned once after tuning (`benchmarks/results/sui-move-realworld/2026-12-14_heldout-frozen.json`).

---|---|---|---|
| `shift_overflow_guard_mask` | High | Cetus, May 2025 | Shift guard bounded by `0xff..ff << k` instead of `2^(bits-k)`; Move does not abort on `<<` overflow |
| `unchecked_left_shift` | Medium | — | `x << k` with no preceding bound on `x` |
| `public_flash_loan_without_receipt` | High | Nemo, Sep 2025 | Plain-`public` flash/borrow function returning no hot-potato receipt |
| `droppable_flash_receipt` | High | — | Receipt/loan struct with the `drop` ability |
| `mutating_query` | Medium | Nemo, Sep 2025 | `get_*`/`query_*`/`preview_*` function writing through a `&mut` parameter |

`+`, `-` and `*` are no longer reported as unchecked on Move, since Move aborts on
their overflow. Reproduce the counts with `python benchmarks/sui_move_poc_eval.py`.

---

## Stellar/Soroban (Roadmap)

**Status:** 🛣️ Roadmap - Experimental (pattern detection only)

### Languages
- Rust with Soroban SDK

### Detected Vulnerabilities
- Missing authorization checks
- Panic/unwrap in contracts
- Cross-contract call risks
- TTL (Time-To-Live) issues
- Token transfer vulnerabilities
- Unsafe storage patterns

### Usage
```bash
miesc scan contract.rs --chain stellar
```

---

## Algorand (Roadmap)

**Status:** 🛣️ Roadmap - Experimental (pattern detection only)

### Languages
- TEAL (assembly)
- PyTeal (Python DSL)

### Detected Vulnerabilities
- Rekey attacks
- Close-to attacks
- Inner transaction safety
- Group transaction validation
- Unchecked transaction fields
- Asset clawback risks
- Logic signature vulnerabilities

### Usage
```bash
miesc scan approval.teal --chain algorand
miesc scan contract.py --chain algorand  # PyTeal
```

---

## Cardano (Roadmap)

**Status:** 🛣️ Roadmap - Experimental (pattern detection only)

### Languages
- Plutus (Haskell)
- Aiken

### Detected Vulnerabilities
- Double satisfaction attacks
- Datum hijacking
- Unauthorized minting
- Missing signer checks
- UTXO contention issues
- Redeemer validation gaps
- Time-lock bypasses

### Usage
```bash
miesc scan validator.hs --chain cardano   # Plutus
miesc scan validator.ak --chain cardano   # Aiken
```

See [`docs/guides/CARDANO.md`](./guides/CARDANO.md) for inputs, detectors, output and limitations.

---

## Recommendations

### For Production Audits
Use **EVM analysis** for a full security assessment:
- Full 9-layer defense coverage
- 50 integrated tools / 35 analysis modules
- Backed detection numbers (SmartBugs full corpus: 95.8% recall; see the README benchmarks)
- Professional report generation

### For Research/Exploration
Non-EVM analyzers are useful for:
- Initial vulnerability scanning
- Pattern identification
- Security research
- Pre-audit exploration

**Do not rely on roadmap (non-EVM) analyzers for production security decisions.**

---

## Roadmap

| Phase | Chains | Target |
|-------|--------|--------|
| Current (v6.9.0) | EVM | Production (9 layers, 35 modules) |
| Next | Solana, NEAR | Experimental adapters → validated analysis |
| Later | Move, Stellar | Formal-verification research |
| Future | All chains | Production-grade multi-chain |

> The research direction behind this roadmap — whether detection intelligence transfers
> *across execution models*, with an invariant theory that predicts the boundary and
> independent per-chain corpora to measure it — is set out in
> [Does Security Intelligence Transfer Across Execution Models? — A 2027 Research Program](research/UNIFIED_CROSSCHAIN_INTELLIGENCE_RESEARCH_20261113.md).

---

## Contributing

We welcome contributions to improve multi-chain support:

1. **Add detection patterns** - Extend vulnerability patterns for any chain
2. **Tool integration** - Help integrate chain-specific security tools
3. **Testing** - Provide test cases from real vulnerabilities
4. **Documentation** - Improve chain-specific documentation

See [CONTRIBUTING.md](./CONTRIBUTING.md) for guidelines.
