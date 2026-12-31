# Move (Sui / Aptos) analysis (experimental)

MIESC analyzes Move modules with a built-in, **pattern-based** analyzer
(`miesc/adapters/move_adapter.py`). It does not run an external Move tool: there is
no Move compiler, prover or Sui/Aptos CLI in the analysis path. This is
**experimental**. The detectors are tuned for **Sui**; Aptos is parsed but gets
almost no Aptos-specific checks. See [`docs/MULTICHAIN.md`](../MULTICHAIN.md) for
status across chains.

## Install

Nothing extra is needed: the analyzer ships with MIESC and has no external
dependency.

## Analyze a `.move` file

```bash
miesc analyze MyModule.move
miesc analyze MyModule.move -o report.json    # JSON findings
miesc analyze MyModule.move --ci              # exit 1 on critical/high findings
miesc analyze module.move --chain move        # override extension detection
```

`miesc analyze` routes `.move` files to the Move analyzer. It analyzes one file
per invocation. (`docs/MULTICHAIN.md` also shows `miesc scan module.move --chain sui`;
the code path described here is `miesc analyze`.)

From Python:

```python
from miesc.adapters.move_adapter import analyze_move_module, MoveChainVariant

analyze_move_module("sources/pool.move", MoveChainVariant.SUI)
```

Notes on chain selection:

- The variant is inferred from the source: `sui::` / `sui_framework` selects Sui,
  `aptos_` / `aptos::` selects Aptos; otherwise the constructor default (Sui) stays.
- The `miesc analyze` command always builds the analyzer with the default Sui variant
  and relies on that source-based detection.
- Sui-only checks (object safety) are skipped when the variant is Aptos.

## What it detects

Findings come from semantic (regex/structure-based) checks, not from a type-checked
AST.

| Pattern | Severity | What it flags |
|---|---|---|
| `shift_overflow_guard_mask` | High | Shift guard bounded by `0xff..ff << k` instead of `2^(bits-k)` (Cetus, May 2025). Move aborts on `+ - *` overflow but not on `<<` |
| `shift_overflow_guard_off_by_one` | High | Guard `n > 2^k` where `n >= 2^k` is needed before `n << (bits-k)` |
| `public_flash_loan_without_receipt` | High | Plain-`public` flash function that returns no hot-potato receipt (receipt types are resolved across the package's sibling files) |
| `droppable_flash_receipt` | High | Flash receipt/loan struct that has `drop` |
| `mutating_query` | Medium | `get_*` / `query_*` / `preview_*` function that writes through a `&mut` parameter |
| `capability_minted_publicly` | High | Public function that packs a privileged `*Cap` object without holding a capability or one-time witness (skips `init` and `#[test_only]`) |
| object ownership | Medium | Sui entry function that takes `&mut` and mentions "shared" in its signature. This is a narrow textual check |

The name-based pattern groups (object transfers, entry points, witnesses, flash/hot-potato
names, `borrow_global_mut`, `move_to`, and so on) are informational or deliberately
not reported, so they do not appear as findings. `+ - *` and abort
codes are not reported: Move already aborts on arithmetic overflow, and
reporting them produced only false positives on audited code.

Findings use the MIESC normalized schema and can be exported like the other chains.

## Maturity

- **Sui: experimental.** The incident-derived detectors above were checked against
  vulnerable/patched PoCs in `benchmarks/datasets/sui-move-poc/` and against real code
  pinned in `benchmarks/ground_truth/sui_move_realworld.json`. Reproduce the PoC
  counts with `python benchmarks/sui_move_poc_eval.py`. Tests:
  `tests/test_sui_move_detectors.py`, `tests/test_move_shift_overflow.py`.
- **Aptos: roadmap.** Parsing and the generic pattern groups run, but there are no
  Aptos-specific detectors (for example none for `borrow_global_mut` / `acquires`
  misuse). A clean Aptos result carries little information.
- The module docstring itself labels the adapter experimental and not
  production-validated; EVM is the production-ready surface.

## Known limitations

- Pattern matching only: no Move compiler, no type information, no data-flow, no
  symbolic execution and no formal verification (no Move Prover integration).
- Per-file analysis. Only the flash-loan receipt check looks at sibling files of the
  package.
- No general recall/precision numbers for Move. The real-world runs are small and
  were used to retire noisy detectors; do not cite detection rates.
- A `0 findings` result is not a clean verdict: only the detectors in the table
  exist. Reentrancy, oracle manipulation, type confusion, package upgrade, dynamic
  field and clock issues appear in the vulnerability enum but have no detector that
  reports them (an oracle-manipulation label is reused only by `mutating_query`).
- Capability checks rely on names (`*Cap`, and a privileged-name filter); capabilities
  with unusual names are missed.
- `miesc analyze` has no `--baseline` or SARIF flow of its own for Move; use the JSON
  output.
