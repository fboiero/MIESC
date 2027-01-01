# Stellar / Soroban analysis (experimental)

MIESC has a built-in **pattern-based** analyzer for Stellar smart contracts written
in Rust with the Soroban SDK (`StellarAnalyzer`, in
`miesc/adapters/stellar_adapter.py`). It is **experimental / roadmap**: detection is
regex and heuristic only, it has no fixture corpus or measured results, and it is
not wired into the CLI. EVM is the production-ready surface. See
[`docs/MULTICHAIN.md`](../MULTICHAIN.md) for status across chains.

## Supported inputs

- A single Rust source file (`.rs`) that uses the Soroban SDK. The analyzer claims
  the `.rs` extension and does not check that the file is a Soroban contract.
- Functions are only parsed inside `#[contractimpl]` blocks; imports are collected
  from `use soroban_sdk`, `crate`, `super` and `self` lines.
- No directory scanning and no `Cargo.toml` handling: pass one file at a time.
- No WASM, no Stellar classic (non-Soroban) operations, no on-chain addresses.

## Required tools

None. The analyzer is pure Python and ships with MIESC. No Rust, Stellar CLI or
Soroban toolchain is needed, and no external Stellar analysis tool is integrated.

## How to run

There is **no CLI command for Stellar today**. `miesc analyze` maps `.rs` files to
`solana` and its `--chain` choices are `ethereum`, `vyper`, `move`, `starknet` and
`solana`. `miesc scan` has no `--chain` option and has no Stellar tool. The
`miesc scan contract.rs --chain stellar` example in `docs/MULTICHAIN.md` does not
match the current CLI.

Use the Python API:

```python
from miesc.adapters.stellar_adapter import StellarAnalyzer, StellarPatternDetector

result = StellarAnalyzer().analyze("contracts/token/src/lib.rs")
# result["status"], result["findings"], result["contract"], result["properties_checked"]

# Or run one detector on a source string:
StellarPatternDetector.detect_panic_in_contract(open("lib.rs").read())
```

Importing the module registers the analyzer with the chain registry
(`miesc.core.chain_abstraction.get_analyzer_for_file`), but nothing in the CLI reads
that registry for Stellar.

## What it detects

Each detector returns findings with `type`, `line`, `message`, `severity` and
`recommendation`. `analyze()` passes the source through all of them.

| Detector | Finding type | Severity | What it flags |
|---|---|---|---|
| `detect_missing_auth` | `missing_auth_check` | High | A `pub` function in a `#[contractimpl]` block that calls `storage().….set(`, `.transfer(`, `.mint(` or `.burn(` and has no `require_auth` in its body |
| `detect_panic_in_contract` | `panic_in_contract` | High | `panic!(` |
| | `unwrap_without_check` | High for `.unwrap()`, Medium for `.expect(`, `unreachable!(`, `todo!(`, `unimplemented!(` | Panicking calls that abort the contract |
| `detect_storage_issues` | `ttl_not_extended` | Medium | Every `storage().<kind>().set(` when the file never mentions `extend_ttl`, `bump`, `get_ttl`, `MAX_TTL` or `LIFETIME_THRESHOLD` |
| `detect_cross_contract_risks` | `cross_contract_unsafe` | High | `env.invoke_contract` with no `require_auth`, `verify` or `check` within 5 lines |
| `detect_arithmetic_issues` | `arithmetic_overflow` | Medium | Up to 5 `+`, `-`, `*` operations, only when the file has no `checked_*` or `saturating_*` call at all |
| `detect_token_issues` | `token_transfer_unchecked` | Critical | `token.transfer(`, `.mint(` or `.burn(` with no `require_auth` in the previous 10 lines |

The analyzer also runs seven patterns taken from 2024-2025 Soroban audits
(`SOROBAN_2024_PATTERNS`). Each is reported at most once per file, at its first
match:

| Pattern | Finding type | Severity | What it flags |
|---|---|---|---|
| `flash_loan_pattern` | `flash_loan_soroban` | High | `fn flash_loan`, `fn flash_borrow` or `borrow … repay` |
| `storage_get_no_check` | `uninitialized_storage` | Medium | `.get(&x)` with no `unwrap_or`, `is_some` or `has` on the line |
| `admin_set_only` | `admin_key_no_rotation` | Medium | `fn set_admin` or `fn initialize … admin`. It does not look for a rotation function. |
| `approve_no_allowance_check` | `approve_race_condition` | Medium | `fn approve(` with no `allowance` on the line |
| `i128_narrow` | `i128_conversion_overflow` | High | `as u64`, `as i64`, `as u32`, `as i32` or `.try_into().unwrap()` |
| `invoke_no_check` | `missing_invoke_result_check` | Medium | `client.<fn>(` not assigned, matched or tested on the line |
| `unbounded_iter` | `unbounded_loop` | Medium | `.iter().for_each` or `for x in y.iter()` |

`analyze(path, properties=[...])` takes `SecurityProperty` values. Only the missing
auth (`ACCESS_CONTROL`), panic/unwrap (`STATE_HANDLING`), cross-contract
(`EXTERNAL_CALLS`) and arithmetic (`ARITHMETIC`) detectors are filtered by it. The
TTL, token and 2024-2025 audit patterns always run.

### Declared but not detected

`StellarVulnerability` also defines `missing_require_auth`, `unprotected_storage`,
`time_bound_missing`, `resource_exhaustion`, `storage_collision`,
`reentrancy_risk`, `event_emission_missing` and `admin_unprotected`. No detector
emits them.

## Output format

`analyze()` returns a dict: `status` (`success` or `error`), `analyzer`
(`StellarAnalyzer`), `version`, `chain_type` (`stellar`), `language` (`rust`),
`contract` (parsed functions, storage variables, events, imports), `findings`,
`execution_time` and `properties_checked`. Findings are normalized by
`AbstractChainAnalyzer.normalize_finding` and carry the finding type, severity,
message and a `Location` (file and line), plus detector extras such as
`function`, `pattern`, `operation` and `recommendation`. On a parse or read error,
`status` is `error` with an `error` message and no findings.

## Maturity

**Experimental / roadmap.** `tests/test_stellar_helpers.py` checks that the panic
and unwrap, TTL and arithmetic detectors fire on a one-line snippet, and that the
token, cross-contract and missing-auth detectors run without error. Most detectors
have no positive or negative test, and there is no fixture set of vulnerable and
fixed Soroban contracts. There is no measured recall or precision, so do not cite
detection rates.

## Known limitations

- Regex matching only: no Rust parse, no symbolic execution, no formal
  verification. Comments and strings are not blanked, so they can cause matches.
- `.unwrap()` and `panic!` are flagged everywhere, including tests and
  intentional checks. Mixed-in test modules add noise.
- File-wide suppressors hide real issues. One `extend_ttl` call anywhere silences
  every `ttl_not_extended`; one `checked_add` anywhere silences
  `arithmetic_overflow`.
- `arithmetic_overflow` matches any ` + `, ` - ` or ` * ` in the source, including
  non-arithmetic uses, and reports only the first 5.
- The auth checks look only for the text `require_auth` nearby. They do not check
  that the right address is authenticated.
- `detect_missing_auth` only sees functions parsed from `#[contractimpl]` blocks.
- `invoke_no_check` matches the variable name `client` only, and
  `cross_contract_unsafe` matches `env.invoke_contract` only.
- `admin_key_no_rotation` does not check for a rotation function, so it fires on
  every contract with `set_admin`.
- Macro-generated code, cross-file flows and multi-line statements are not handled.
- A `0 findings` result is not a clean verdict.
- There is no CLI entry point yet (see *How to run*).
