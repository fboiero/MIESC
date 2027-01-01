# Solana / Anchor analysis (beta)

MIESC analyzes Solana programs written in Rust (Anchor, and native programs that
import `solana_program`) with two tools: a built-in **pattern-based** analyzer
(`solana`, in `miesc/adapters/solana_adapter.py`) and the external
[Auditware Radar](https://github.com/auditware/radar) (`radar`). This guide covers
the built-in analyzer. It is **beta**: detection is fixture-validated, not
validated on real programs. EVM is the production-ready surface. See
[`docs/MULTICHAIN.md`](../MULTICHAIN.md) for status across chains.

## Supported inputs

- A Rust file (`.rs`) that looks like a Solana program: its first 20,000
  characters mention `anchor_lang`, `solana_program` or `declare_id!(`. Other `.rs`
  files are ignored by `miesc scan`.
- A directory: an Anchor project (a directory holding `Anchor.toml`) or a directory
  of Rust sources that import `anchor_lang` / `solana_program`. A directory that
  also contains `.sol` files stays on the EVM path.
- Skipped directories: `target/`, `node_modules/`, `.anchor/`, `tests/`, `test/`,
  `.git/`.
- An Anchor IDL (`.json`) can be parsed into function/argument metadata by the
  Python API, but the detectors run on Rust source only, so an IDL alone yields no
  findings.

## Required tools

- The `solana` analyzer is pure Python, ships with MIESC and is always available.
  No Solana, Anchor or Rust toolchain is needed.
- `radar` is optional and external: it runs as a Docker stack through the `radar`
  wrapper (resolved from `RADAR_BIN`, `~/.radar/radar`, then `PATH`) and needs a
  running Docker daemon. `miesc doctor` shows Radar / Docker status.

## How to run

```bash
miesc scan programs/my_program             # Anchor project or directory of .rs files
miesc scan programs/my_program/src/lib.rs  # a single Anchor/Solana file
miesc doctor                               # Radar / Docker status
```

`miesc scan` on a Solana target runs `radar` plus `solana`. When both flag the same
`solana_class` in the same file, the finding is marked `cross_tool_corroborated`.

Pattern analyzer only (single file, one per invocation):

```bash
miesc analyze program.rs                      # chain detected from .rs
miesc analyze program.rs --chain solana
miesc analyze program.rs -o report.json       # JSON findings
miesc analyze program.rs --ci                 # exit 1 on critical/high findings
```

From Python:

```python
from miesc.adapters.solana_adapter import SolanaPatternAdapter, analyze_solana_program

SolanaPatternAdapter().analyze("programs/my_program")
analyze_solana_program("programs/my_program/src/lib.rs")
```

## What it detects

Regex-based checks on source with comments and strings blanked. Each check uses a
visible control as a suppressor, so correct Anchor code stays quiet.

| Pattern | Severity | What it flags |
|---|---|---|
| `unchecked_arithmetic` | Medium | `+=`, `-=`, `*=` or `x = a + b` on a value named like balance/amount/lamports/etc., without `checked_`/`saturating_`/`wrapping_` on the line |
| `raw_lamport_mutation` | High | Manual lamport writes with no `Signer<`/`is_signer` visible in the file |
| `arbitrary_cpi` | Medium | `invoke`/`invoke_signed` with no `Program<'info, _>`, `require_keys_eq!` or `.key() ==` anywhere in the file |
| `non_canonical_pda` | Medium | `create_program_address` instead of `find_program_address` |
| `unchecked_account_no_constraint` | Medium | `UncheckedAccount`/`AccountInfo` with no `owner`/`address`/`has_one`/`constraint`/`seeds` nearby |
| `insecure_close` | Medium | Lamports zeroed by hand without `close =`, data wipe or closed-account discriminator |
| `type_cosplay` | Medium | `try_from_slice`/`deserialize` on raw bytes with no discriminator check in the file |
| `missing_owner_check` | Medium | Raw data read (`.data.borrow()`, `try_borrow_data`, `unpack`) with no owner check in the file |

The analyzer also runs semantic checks that can add `missing_signer_check` (High:
a handler whose `Context<T>` struct has `#[account(mut` but no `Signer<`,
`is_signer` or `has_one`), `account_data_matching` (Medium, `AccountInfo<'info>`
without a constraint), `arithmetic_overflow` (High, `+=`/`-=`/`*=` without
`checked_` nearby) and `cpi_reentrancy` (High, state written after
`invoke`). Several of these overlap with the table above; findings are merged to
one per file, line and class, keeping the higher severity.

## Output format

`miesc analyze` writes the standard MIESC JSON (`tool: miesc-solana`,
`chain: solana`, normalized findings). The `solana` tool in `miesc scan` returns
findings with these fields:

- `type`, `solana_class` (for example `missing_signer`, `arbitrary_cpi`,
  `type_cosplay`), `severity`, `confidence`, `location` (`file`, `line`),
  `message`, `description`, `recommendation`, `cwe_id`, `owasp_category`,
  `chain: "solana"`, and an id like `solana-<type>-<n>`.
- Confidence is deliberately low and depends on severity: Critical 0.60, High 0.55,
  Medium 0.45, Low 0.40, Info 0.35. Radar's AST-based findings are meant to
  dominate.
- Result metadata includes `maturity: "beta"`, `files_scanned`, and raw/normalized
  finding counts.

## Maturity

**Beta.** On the fixtures in `examples/contracts/solana/` (seven vulnerable
programs, one seeded class each, plus seven fixed versions), the pattern analyzer
found 7/7 seeded classes and 0 findings on the clean set (measured 2026-12-02, see
[`docs/MULTICHAIN.md`](../MULTICHAIN.md)). The corpus is small and hand-written;
it shows that each check fires and stays quiet on the fix. It is not recall or
precision on real programs, so do not cite detection rates.

## Known limitations

- Pattern matching only: no full Anchor/Rust parse, no symbolic execution, no
  formal verification.
- Many suppressors are file-wide. One `Program<'info, _>` anywhere silences
  `arbitrary_cpi` for the whole file, and one owner check or discriminator mention
  silences `missing_owner_check` / `type_cosplay`, so real issues can be missed.
- Macro-generated code, validations split across many lines, cross-file flows and
  Rust raw strings are not handled.
- The semantic checks are coarser than the table: `arithmetic_overflow` and
  `missing_signer_check` can be false positives or misses (for example the
  accounts-struct body is read up to the first `}`).
- Several vulnerability classes in the `SolanaVulnerability` enum (PDA sharing,
  reinitialization, duplicate mutable accounts, sysvar checks, oracle
  manipulation, and others) have no detector in this analyzer.
- A `0 findings` result is not a clean verdict. If Radar is missing or Docker is
  down, `miesc scan` says so rather than presenting the pattern analyzer's result
  as complete.
- `miesc analyze` handles one file per invocation and does not scan directories.
