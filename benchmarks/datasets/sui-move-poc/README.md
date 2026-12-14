# Sui Move PoC corpus (seed for SuiMoveBench)

Small, hand-built Sui Move packages that reproduce the root cause of real Sui incidents.
They are **smoke-tier** fixtures in the sense of `benchmarks/datasets/cairo-curated`: written
by us to exhibit a class, then scanned. They support detection *counts* and regression tests
only; no recall figure is published from this tier.

| Package | Incident | Class | Labels |
|---|---|---|---|
| `cetus-checked-shlw/` | Cetus CLMM, 22 May 2025 (~US$223M) | arithmetic: left-shift overflow guard | `shift_overflow_guard_mask` |
| `nemo-flash-query/` | Nemo, 7 Sep 2025 (~US$2.6M) | public flash loan without receipt; query that mutates state | `public_flash_loan_without_receipt`, `mutating_query` |
| `flash-receipt-drop/` | — (Sui hot-potato class) | flash-loan receipt with `drop` | `droppable_flash_receipt` |

Labels: `benchmarks/ground_truth/sui_move_poc_labels.json`. Counts:
`python benchmarks/sui_move_poc_eval.py` (seed run in
`benchmarks/results/sui-move-poc/2026-12-14_seed.json`: 4/4 vulnerable entries detected,
0/4 clean entries with findings, no findings in test modules).

## cetus-checked-shlw

Move aborts on `+`, `-` and `*` overflow but not on `<<`: bits shifted past the width are
dropped. The integer-mate `checked_shlw` guard compared the operand with
`0xffffffffffffffff << 192` (= 2^256 - 2^192) instead of 2^192, so every value in
[2^192, 2^256 - 2^192] passed and `n << 64` silently truncated. In the CLMM's
`get_delta_a`, that let a position with enormous liquidity be opened for a deposit of one unit.

- `sources/math_u256_vulnerable.move`: the faulty guard (reconstruction of the pre-patch code).
- `sources/math_u256_fixed.move`: the patched guard, `n >= 1 << 192`.
- `sources/clmm_math.move`: minimal `get_delta_a` model that consumes either version.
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

Model of the two flaws in Nemo's post-mortem: an internal `flash_loan` deployed as
`public` with no receipt, and `get_sy_amount_in_for_exact_py_out` taking the market by
`&mut` and refreshing a cached index. The tests drain 90% of the SY reserve, refresh the
index through the query and buy PY at one tenth of the fair price. The patched version
returns a hot-potato `FlashReceipt` (repaid with a fee or the transaction aborts) and
reads the market immutably. Names follow the post-mortem; the pricing is a minimal
stand-in, not Nemo's code.

## flash-receipt-drop

Same lender twice: with `FlashReceipt has drop` a borrower discards the receipt and keeps
the funds (the test passes); with no abilities the only way out is `repay`.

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
