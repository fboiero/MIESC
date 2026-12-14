# Sui Move PoC corpus (seed for SuiMoveBench)

Small, hand-built Sui Move packages that reproduce the root cause of real Sui incidents.
They are **smoke-tier** fixtures in the sense of `benchmarks/datasets/cairo-curated`: written
by us to exhibit a class, then scanned. They support detection *counts* and regression tests
only; no recall figure is published from this tier.

| Package | Incident | Class | Labels |
|---|---|---|---|
| `cetus-checked-shlw/` | Cetus CLMM, 22 May 2025 (~US$223M) | arithmetic: left-shift overflow guard | `benchmarks/ground_truth/sui_move_poc_labels.json` |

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

## Related work

Belobog (Kong et al., arXiv:2512.02918) is a type-aware Move fuzzer that reproduces the Cetus
exploit dynamically. The detector here is static and pattern-based; the two are complementary
and Belobog is a planned baseline for SuiMoveBench.
