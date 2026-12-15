# Sui Move PoC corpus (seed for SuiMoveBench)

Small, hand-built Sui Move packages that reproduce the root cause of real Sui incidents.
They are **smoke-tier** fixtures in the sense of `benchmarks/datasets/cairo-curated`: written
by us to exhibit a class, then scanned. They support detection *counts* and regression tests
only; no recall figure is published from this tier.

| Package | Incident | Class | Expected pattern |
|---|---|---|---|
| `cetus-checked-shlw/` | Cetus CLMM, 22 May 2025 (~US$223M) | arithmetic: left-shift overflow guard | `shift_overflow_guard_mask` |
| `nemo-flash-query/` | Nemo, 7 Sep 2025 (~US$2.6M) | public flash loan without receipt; query that mutates state | `public_flash_loan_without_receipt`, `mutating_query` |
| `flash-receipt-drop/` | — (Sui hot-potato class) | flash-loan receipt with `drop` | `droppable_flash_receipt` |
| `admin-cap-leak/` | — (capability leak class) | `AdminCap` packed by a public function | `capability_minted_publicly` |

All packages except `cetus-checked-shlw` (pure math, like the real integer-mate) use the Sui
framework: shared objects, `Coin`, `Balance` and `test_scenario` transactions from distinct
addresses. Labels: `benchmarks/ground_truth/sui_move_poc_labels.json`. Counts:
`python benchmarks/sui_move_poc_eval.py` (`benchmarks/results/sui-move-poc/2026-12-14_seed.json`:
5/5 vulnerable entries detected, 0/5 clean entries with findings, no findings in test modules).

Real code is evaluated separately by `benchmarks/sui_move_realworld_eval.py`
(integer-mate commits around the exploit, plus audited Sui repositories pinned to a commit).

## cetus-checked-shlw

Move aborts on `+`, `-` and `*` overflow but not on `<<`: bits shifted past the width are
dropped. The integer-mate `checked_shlw` guard compared the operand with
`0xffffffffffffffff << 192` (= 2^256 - 2^192) instead of 2^192, so every value in
[2^192, 2^256 - 2^192] passed and `n << 64` silently truncated. In the CLMM's
`get_delta_a`, that let a position with enormous liquidity be opened for a deposit of one unit.

- `sources/math_u256_vulnerable.move`: the faulty guard (reconstruction of the pre-patch code).
- `sources/math_u256_fixed.move`: the patched guard, `n >= 1 << 192`.
- `sources/clmm_math.move`: minimal `get_delta_a` model that consumes either version.
- `tests/cetus_shlw_property_tests.move`: property-based tests over 2,000 xorshift samples
  spread across all magnitudes: the patched version satisfies "overflow iff n >= 2^192" and
  "no overflow implies the shift is lossless" on every sample; the vulnerable one violates them.
- `../sui-move-specs/cetus-checked-shlw-specs*`: the overflow-flag property as a Sui Prover
  specification. CI requires a proof for the patched version and a failure for the vulnerable
  one; the prover's counterexample for the vulnerable version is n = 2^192
  (6277101735386680763835789423207666416102355444464034512896), returning 0 with no overflow.
- `tests/cetus_shlw_tests.move`: boundary, missed overflow, and the economic effect
  (vulnerable path charges 1 unit for liquidity 2^127 + 1 over a 2^65 Q64.64 price range;
  the patched path aborts with `EMulOverflow`).

Run the Move tests with the Sui CLI:

```bash
cd benchmarks/datasets/sui-move-poc/cetus-checked-shlw
sui move test
```

The same expected values are checked without the Sui CLI by an exact Python model of u256
`<<` in `tests/test_move_shift_overflow.py`, which also covers the MIESC detector:

```bash
pytest tests/test_move_shift_overflow.py
```

## nemo-flash-query

Model of the two flaws in Nemo's post-mortem, on a shared `Market` holding `Balance<SY>` and
`Balance<PY>`: an internal `flash_loan` deployed as `public` that returns a `Coin<SY>` with no
receipt, and `get_sy_amount_in_for_exact_py_out` taking the market by `&mut` and refreshing a
cached index. In one transaction from an unprivileged address the test borrows 90% of the SY
reserve, refreshes the index through the query, buys 100,000 PY for 10,000 SY (a tenth of the
fair price) and keeps the remaining 890,000 SY. The patched version returns a hot-potato
`FlashReceipt` (repaid with a fee or the transaction aborts) and reads the market immutably.
Names follow the post-mortem; the pricing is a minimal stand-in, not Nemo's code.

## flash-receipt-drop

Same generic `Pool<T>` lender twice: with `FlashReceipt has drop` a borrower discards the
receipt and keeps the coins (the test passes); with no abilities the only way out is `repay`.

## admin-cap-leak

A treasury guarded by `AdminCap`. The vulnerable module also exposes
`public fun new_admin_cap`, so an address that never received the capability mints one and
withdraws user deposits; in the patched module the only `AdminCap` is created in `init`.

## Running everything

```bash
for p in benchmarks/datasets/sui-move-poc/*/; do (cd "$p" && sui move test); done
pytest tests/test_move_shift_overflow.py tests/test_sui_move_detectors.py
python benchmarks/sui_move_poc_eval.py
```

The optional workflow `.github/workflows/sui-move.yml` runs all three on GitHub.

## Related work

Belobog (Kong et al., arXiv:2512.02918) is a type-aware Move fuzzer that reproduces the Cetus
and Nemo exploits dynamically. The detector here is static and pattern-based; the two are complementary
and Belobog is a planned baseline for SuiMoveBench.
