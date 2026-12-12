# cairo-curated — labelled Cairo/Starknet vulnerability benchmark corpus

Grant Starknet Foundation **Milestone 1**: a reproducible, externally-labelled Cairo corpus
with honest per-class recall, comparable to the SmartBugs-curated suite for EVM. Prerequisite
for M2 (≥90% recall on this corpus).

- **Methodology & roadmap**: [`docs/plans/2026-12-10_CAIRO_CURATED_M1_PLAN.md`](../../../docs/plans/2026-12-10_CAIRO_CURATED_M1_PLAN.md)
- **Labels (ground truth)**: [`benchmarks/ground_truth/cairo_curated_labels.json`](../../ground_truth/cairo_curated_labels.json)
- **Scorer**: [`benchmarks/cairo_curated_eval.py`](../../cairo_curated_eval.py)
- **Results**: `benchmarks/results/cairo-curated/<date>_*.json`

## Status: v0.2 (harness + smoke + ported + first native-2x tier — recall is PROVISIONAL only)

This corpus lands the **measurement harness**, a 2-contract **smoke test**, the **ported tier**
(2 Damn Vulnerable DeFi Cairo challenges), and the **first independent `native-2x` tier** (9
third-party CTF challenges that compile on 2.20 unmodified, stored **by reference**). The smoke
contracts were *written to exhibit* a class, so a "recall" on them would be circular; the ported
contracts are logic/economic bugs static analysis is expected to miss — both report **counts
only**. The native-2x tier produces an independent recall number, but it is **PROVISIONAL**: the
negatives null control the plan's gate needs exists only as an insufficient seed (its independent
negatives control four of seven mapped classes — access_control, l1_l2_messaging, arithmetic,
array_span_misuse — all four false positives), and these are constructed CTF challenges, not
real-world onchain exploits.

The path to the full 30–50 externally-sourced contracts is the itemized roadmap in the plan
document. A **published** recall figure appears only once the independent tiers are populated with
real-world contracts **and** every class with a mapped detector is controlled by an independent
clean negative at a low false-positive rate.

```
cairo-curated/
  README.md
  PROVENANCE.md                 # per-contract origin, license, compile status, authorship
  .gitignore                    # ignores .fetch-cache/ (referenced sources are never committed)
  .fetch-cache/                 # (gitignored, created at eval time) referenced upstreams @ pinned SHA
  smoke/
    vulnerable/*.cairo          # constructed minimal examples of a class (harness smoke test)
  ported/
    LICENSE.dvd-cairo           # vendored upstream MIT license (Damn Vulnerable DeFi)
    vulnerable/*.cairo          # external contracts ported Cairo 2.0.1 -> 2.20 (counts only)
  native-2x/                    # external, unmodified, compiles @2.20 [independent] — stored BY
                                #   REFERENCE in labels (fetch block), not vendored (unlicensed upstream)
  onchain/                      # (pending) real exploited contracts (e.g. zkLend) [independent]
```

Referenced (`native-2x`) entries vendor **no source**: their upstream (devnet0x challenge factory)
declares no license, so each label carries a `fetch` block (repo + pinned commit + path) and the
scorer clones that commit into the gitignored `.fetch-cache/` at eval time. Reproducible by SHA,
license-clean.

## How to run

```bash
python benchmarks/cairo_curated_eval.py \
  --out benchmarks/results/cairo-curated/$(date +%Y-%m-%d)_run.json
```

Requires the pinned Caracal fork (adrienlacombe v0.3.0, bundled Cairo 2.20) on `PATH` or via
`--caracal` / `CARACAL_BIN`. See `docs/guides/CAIRO.md` and `scripts/bootstrap_researcher_tools.sh`.

## Honesty rules

1. **Labels are fixed before scanning** — never read from tool output.
2. **No circularity**: Caracal's own detector test fixtures (`examples/contracts/cairo/caracal_poc/`)
   are EXCLUDED. Recall on them would be true by construction (see `benchmarks/cairo_conformance.py`).
   The `smoke` tier here is likewise built-to-be-caught, so it publishes no recall.
3. **Compile failures** are reported as `no_compile` (decided by Caracal's exit code) and are
   excluded from the recall denominator — the same way `no_source` is — never silently dropped.
4. **Tiers are reported separately.** The headline *independent* recall is computed on
   `native-2x` + `onchain` only. `smoke` and `ported` never fold into that figure.
5. **The finding→class match is PROVISIONAL** until every class with a mapped detector is controlled
   by an independent clean negative at a low false-positive rate: the match is class-level, so an
   incidental finding of the right class still credits a hit. A null-control seed now exists but its
   independent negatives control four of seven mapped classes (access_control, l1_l2_messaging,
   arithmetic, array_span_misuse), all four false positives, so no recall is published yet.
6. **No curation toward detectable bugs.** Real exploits are often logic/economic/oracle bugs
   static analysis cannot catch; a MISS is a published result.
7. **No Cairo rate** goes into README/MULTICHAIN/grant/paper text until a dated independent result exists.

## v0 seed result (2026-12-10)

`smoke` tier: 2 contracts, both compile under the fork, both detected at the class level
(access_control, l1_l2_messaging). This validates the pipeline — compile → scan → class-map via
the live adapter taxonomy → tier-separated report. It establishes a working, reproducible harness,
**not** a recall rate. `independent_recall` is intentionally empty until the porting roadmap lands
`native-2x`/`onchain` contracts.

## v0.1 ported result (2026-12-10) — `2026-12-10_ported-dvd.json`

Porting roadmap step P1 (Damn Vulnerable DeFi Cairo, `credence0x` @ `0c807a2`, MIT). The repo has
exactly **2** challenge contracts at that SHA (not the ~15 of the Solidity original). Both port
to Cairo 2.20 (a syntax + storage-representation port, **not byte-for-byte** — some edits were our
choices; see `PROVENANCE.md`) and both are **MISSED** by Caracal at the class level — as expected,
because they are logic/economic bugs (flash-loan accounting, spot-oracle manipulation) that static
analysis does not model (honesty rule 6). The `ported` tier reports detection **counts only** and
never folds into the independent figure.

The run also executes a **wrong-label control** over the compiled contracts (a class-level matcher
check in the spirit of `evmbench_matcher_null_control`). It shows the matcher is not perfectly
specific — under a wrong label the ported contracts would be mis-credited — so the match stays
PROVISIONAL and **no recall is published**; read its `per_contract` list in the result JSON rather
than the aggregate at this size. This is **not** the negatives null control the plan's gate needs
(contracts with no real vulnerability), which now exists only as an **insufficient seed** (most
scored classes uncontrolled). Note also that a few of
the findings are **port-induced** (see `PROVENANCE.md`): for `ported` entries an edit of ours
could turn a MISS into a false HIT, so P2–P4 ports must be compiler-forced changes only. Reaching
a recall figure needs P2–P4 (class-diverse, independent contracts) plus the negatives null control
on an adequately sized set.

## v0.2 native-2x result (2026-12-10) — `2026-12-10_native2x-ref.json`

First **independent** tier. Nine third-party CTF challenges from the devnet0x Starknet Security
Challenges Factory (`@85b1e8f2`), several of them Cairo ports of Ethernaut levels. They are
**not written or edited by us** and each **compiles UNMODIFIED on the 2.20 fork**. Because the
upstream declares no license, the source is **not vendored** — each label fetches the pinned commit
into the gitignored cache and scans it (see the status section and `PROVENANCE.md` for the full
per-challenge table and the class-derivation rationale).

Of the 14 challenges in the factory, **9 are scored** (CC-005..CC-013) and all 9 compile
unmodified; **3 are HIT**. Two more are recorded as `no_compile` (CC-014 `challenge7_erc20`,
CC-015 `challenge8_dex` — their vuln lives in multi-file sets that do not compile standalone on the
fork; kept visible per honesty rule 3, excluded from the recall denominator). Challenges 1–3 are
intro stubs with no vulnerability and are not labelled. The independent recall rate itself lives
**only in the result JSON** (it is PROVISIONAL, not a headline). The per-class counts are the real,
honest signal:

- **access_control — 2 of 2 caught.** Fallout's HIT is INCIDENTAL: Caracal's `tx-origin` detector
  fired on a tx-origin check in `isComplete`, not on the fake-`#[external(v0)]`-constructor the
  label describes (right class, different site). Telephone's HIT is direct (its tx.origin auth).
- **bad_randomness — 1 of 2 caught.** CC-006 (block-number/timestamp entropy) caught by
  `block-values-for-randomness`; **CoinFlip's `transaction_hash` entropy MISSED** by that same
  detector — a genuine gap, not a labelling error.
- **business_logic — 0 of 5 (all MISS, by design).** Readable secret, brute-forceable commitment,
  ERC20 lockout bypass, error-driven drain, "private" vault: none maps to a detector.

The figure is **provisional** for two reasons: the **negatives null control is only a seed** (its
independent negatives control four of seven mapped classes — access_control, l1_l2_messaging,
arithmetic, array_span_misuse — all four false positives; the three remaining classes
(bad_randomness, reentrancy, unchecked_return) have no independent negative), and native-2x here is
independent but **constructed** (CTF), not real-world onchain.
The result JSON
tags `independent_recall` accordingly. The wrong-label control runs over all 14 compiled contracts;
read its `per_contract` list in the JSON, not the aggregate.

**onchain tier remains empty.** The real target — zkLend V1 Core, whose BUSL-1.1 change date has
passed so it is now MIT/Apache-2.0 redistributable — does **not** ingest on the 2.20 fork (old
Cairo 1.x crate → caracal exit 101). Using it would need an old Cairo-1.x toolchain or a port that
forfeits "unmodified"/independence. Tracked in `PROVENANCE.md` and the plan.

## Negatives null control (SEED — does NOT open the recall gate)

The specificity side: a contract with **no** vulnerability should credit **no** class it is claimed
clean for; any such class still credited is a false positive. This is the control rule 4/5 require
before any recall is published. The scorer scans the labels file's separate `negatives` list (kept
entirely out of the positive path) via `--neg-out`, writing its own result file. Of the eight
classes, **seven have a mapped detector**; **`business_logic` has none**, so it can never be
credited and is uncontrollable by construction (reported under `classes_without_detector`, outside
the gate). Three kinds, reported separately and never pooled:

- **referenced-clean** (7, by reference — the only independent kind): the 4 devnet0x intros plus three
  StarkWare Cairo-compiler test fixtures — **NEG-013** (token_bridge, l1_l2_messaging), **NEG-014**
  (test_contract, arithmetic) and **NEG-015** (account, array_span_misuse). NEG-014/NEG-015 were
  selected by a **fixed rule** over the depth-1 `contracts/` files of `cairo_level_tests` (every
  self-contained `.cairo` exercising a still-uncontrolled class's detector surface for which a clean
  claim can be made from the source); NEG-013 predates the rule and satisfies it retroactively. Rule +
  per-file include/exclude table in `PROVENANCE.md`.
  **All three are FALSE POSITIVES**, and NEG-014/NEG-015 independently reproduce the NEG-007/NEG-011
  over-fires on StarkWare compiler test fixtures: `felt252-unsafe-arithmetic` fires on test_contract's
  `x += 1` / `x + internal_func()` (a felt252 storage counter, no entrypoint-parameter operand —
  `felt252_overflow.rs` reports felt252 arithmetic even when untainted by a parameter), and
  `use-after-pop-front` fires on account's `__execute__` drain of `Array<Call>` (a struct array the
  detector does not skip, consumed in a loop and never reused). challenge1/2/7 exercise no class surface (nothing to spuriously
  fire); **challenge3** does exercise `access_control` (it uses the tx-origin value to read a nickname,
  guarding nothing) and Caracal's `tx-origin` detector fires on it — a **false positive** for
  access_control (these four were scanned during the native-2x pass before being designated negatives,
  disclosed in `PROVENANCE.md`; designation is from the source, not the scan). **NEG-013** is a
  StarkWare Cairo-compiler test contract `token_bridge.cairo` (identity `'STARKGATE'`, a test fixture
  modeling the StarkGate bridge — not an audited production deployment) from the compiler repo
  (`starkware-libs/cairo` v2.20.0, Apache-2.0, unmodified by reference), the first independent negative
  exercising `l1_l2_messaging`. The single file does not compile standalone (edition ambiguity as a bare file),
  so the target is its crate directory (`cairo_level_tests`, whose `cairo_project.toml` sets
  `edition = 2024_07`), compiled in-process with source locations and findings scoped to the file. It
  is a **false positive**: `controlled-l1-message` fires on `send_message_to_l1` (:130) because the
  recipient is read from storage (governor-set), which the detector reports as a "user controlled
  to_address" (the precise taint cause is not isolated — the recipient reaches the syscall through a
  `self` helper); the
  inbound `#[l1_handler]` is correctly clean (`unchecked-l1-handler-from` does not fire — from_address
  is asserted). It also fires `reentrancy-events` (:123), credited-outside-claim (the clean claim is
  scoped to `l1_l2_messaging`).
- **constructed-fixed** (2, vendored, written AFTER seeing which slugs fire — the mirror of the
  smoke tier, counts only, never pooled): `fixed_vault_upgrade` (owner-guarded `upgrade`) and
  `validated_l1_deposit` (from_address check). Each **did silence its targeted slug**
  (`unprotected-replace-class`, `unchecked-l1-handler-from`) — positive specificity evidence. But
  neither is class-clean for what it claimed: the fixed upgrade is claimed clean for access_control
  yet is **still credited** there via `controlled-replace-class` + the fix-induced
  `unchecked-zero-owner` — a false positive. The fixed handler credits `felt252-unsafe-arithmetic`,
  but arithmetic was **never claimed clean** (clean_for is `l1_l2_messaging` only), so that is
  recorded as credited-outside-claim, not a false positive, and arithmetic stays uncontrolled. So
  the class-level matcher is noisy — a class can be credited by a detector unrelated to the fixed
  bug — which is exactly why the positive recall stays provisional. Fixes not edited after the scan.
- **constructed-clean** (6, vendored, NEG-007..012, counts only, never pooled): fresh clean
  contracts we wrote, one per mapped-detector class that the referenced/constructed-fixed negatives
  do not yet control (reentrancy, arithmetic, unchecked_return, bad_randomness, array_span_misuse),
  plus NEG-012 (a second, post-hoc array_span_misuse clean — see below).
  Each CONTAINS the construct its detector keys on but on the **safe side** of it (e.g. felt252
  arithmetic with no user-controlled operand; a block value used for a deadline, not entropy). Each
  `.cairo` source, its `clean_for` claim and the expected-silent slug were committed BEFORE the scan
  result. These are ours and **not independent**, so they probe specificity but do not open the
  gate. Outcome: three are clean for their claimed class (bad_randomness, reentrancy,
  unchecked_return), each now with a **committed** firing twin (CC-019/CC-017/CC-018 respectively —
  see the next subsection), and **two are over-fire false positives**.
  **NEG-007**: `felt252-unsafe-arithmetic` fired on an internal `counter + 1` with no user-controlled
  operand; the finding message is a blanket "felt252 add is not overflow-safe" with no operand-source
  condition, so it over-fires relative to the detector's "user-controlled params" description.
  **NEG-011**: legitimate clean code that sums a `Span<u128>` with `pop_front` and never reuses the
  span, yet `use-after-pop-front` FIRED — the detector counts the POPPED VALUE used in an arithmetic
  or function call as "using the span" (the value is taint-linked to the span). Isolated with
  one-variable probes: `let _x = *v;` is silent, `let _x = *v + 1;` fires, and a counter not derived
  from the contents is silent — so any real computation on popped data is flagged. Both "expected silent" claims were committed before the scan.
  For array_span_misuse the detector is nonetheless demonstrably **live**: the smoke contract
  **CC-016** (`array_use_after_pop.cairo`, a u128 array emitted after `pop_front`) is a committed
  TRUE-POSITIVE that fires `use-after-pop-front` at line 26. The element type is u128 throughout
  because the detector **skips all felt252 `pop_front` by design** (source: those pops are the
  compiler's inlined `Serde::deserialize`, indistinguishable from user pops). **NEG-012** (post-hoc,
  disclosed as such) is the clean counterpart: it drains a `Span<u128>` with `pop_front` to COUNT
  elements (popped values never used in a computation, span unused after the loop) and stays SILENT.
  So the three together mark the detector's boundary — CC-016 fires (true positive), NEG-011 fires
  (false positive), NEG-012 is silent (true negative) — proving `use-after-pop-front` is not a
  fire-on-everything detector: its over-fire needs the popped value to flow into a call/arithmetic.
  Full outcome in `2026-12-10_negatives-null-control-v2.json` (positive tiers in
  `2026-12-10_positive-16label.json`).

**This seed is INSUFFICIENT.** The gate needs every mapped-detector class (seven) controlled by an
**independent** clean negative at a low false-positive rate. The independent (referenced) negatives
now control **four of seven** mapped classes — `access_control` (NEG-003), `l1_l2_messaging` (NEG-013),
`arithmetic` (NEG-014) and `array_span_misuse` (NEG-015) — and **all four are FALSE POSITIVES**. So the
coverage is 4 of 7, but with a 4-of-4 independent false-positive rate, which is the opposite of what the
gate's "low false-positive rate" clause needs: the gate stays **CLOSED**. The three classes with no
independent negative at all are **bad_randomness, reentrancy, unchecked_return** — and their absence is
bound to the detector surfaces found in `cairo_level_tests`: no depth-1 contract cleanly exercises
bad_randomness (only the excluded kitchen-sink `libfuncs_coverage` touches block values) or
unchecked_return (no contract there calls an external token besides token_bridge, which is NEG-013),
and the reentrancy surface IS present (`new_syntax_test_contract` calls out before its state write;
token_bridge emits after its burn at :123) but is recorded as *surface exercised, clean not asserted* —
a clean claim there would be selecting on predicted output. The constructed-clean set still probes the
three remaining classes (bad_randomness/reentrancy/unchecked_return clean, each with a firing twin) but
is not independent. `business_logic` is outside the gate (no detector). The independent recall stays
PROVISIONAL. Full outcome in `2026-12-10_negatives-null-control-v4.json` (NEG-007/NEG-011 context in
`...-v2.json`, NEG-013 in `...-v3.json`).

```
  negatives/
    clean/*.cairo               # constructed-fixed negatives (vendored); referenced ones are by fetch
```

Run it with:

```bash
python benchmarks/cairo_curated_eval.py \
  --neg-out benchmarks/results/cairo-curated/$(date +%Y-%m-%d)_negatives-null-control.json
```

## Committed true-positive firing twins (CC-017/018/019) — detector-boundary control, NOT independence

The three constructed-clean negatives for **reentrancy** (NEG-009), **unchecked_return** (NEG-010) and
**bad_randomness** (NEG-008) each needed a *committed* firing twin so their silence is demonstrably
meaningful — the CC-016/NEG-012 model already applied to array_span_misuse. Before this increment,
reentrancy's twin was only a scratchpad probe (uncommitted) and unchecked_return's was an *incidental*
finding inside NEG-009; bad_randomness's twin was the by-reference independent hit CC-006 (needs a
network fetch). This increment adds three **smoke** hosts, each a *minimal vulnerable counterpart* of
its clean negative (not a one-change twin — each adds/removes more than one line; the deposit/funding
path is elided exactly as in the clean twins, so the construct, not a full exploit, is what is
reproduced). Each was scanned with the local caracal and **verified from `detected_findings`** at the
pre-registered site (`2026-12-11_smoke-tp-boundary.json`, full positive snapshot
`2026-12-11_positive-19label.json`):

- **CC-017** `reentrant_withdraw.cairo` — `reentrancy` **FIRED** at :53 (external transfer) + :55
  (balance write after the call). Twin of NEG-009. (Also fired unchecked-transfer/unused-return at :53
  and unchecked-zero-owner at :40 — credited-outside-claim; the labelled class is reentrancy.)
- **CC-018** `unchecked_transfer_payout.cairo` — `unchecked-transfer` + `unused-return` **FIRED** at :55
  (dropped transfer bool after a debit). Twin of NEG-010.
- **CC-019** `block_randomness_lottery.cairo` — `block-values-for-randomness` **FIRED** at :39
  (`pedersen(block_timestamp, block_number)` as entropy); only detector that fired. Twin of NEG-008;
  same mechanism as the independent hit CC-006, now also committed self-contained (offline, no fetch).

So **six of the seven mapped classes now have a committed labelled TRUE-POSITIVE** — all but
`arithmetic`, which has only *incidental* `felt252-unsafe-arithmetic` fires (on CC-002, NEG-006, NEG-007)
and no dedicated labelled TP — and reentrancy/unchecked_return/bad_randomness each now have a committed
**TP/TN boundary pair**. What that pair shows, per class: the detector **fires** on the vulnerable
counterpart (CC-017/018/019) and is **silent** on the one constructed clean twin (NEG-009/010/008) — a
sensitivity check plus a single clean-point check, **not** a claim of general specificity (the
reentrancy family in particular still credits its class incidentally on unrelated contracts — CC-003..007,
CC-013 — see the wrong-label control). **This is detector-boundary control (constructed), NOT
independence.** These hosts are OURS, in the `smoke` tier (counts only), so they publish no recall and
**do not move the independent-negative gate**: it stays at **four of seven** mapped classes controlled by
an *independent* negative (all four false positives), and bad_randomness/reentrancy/unchecked_return
remain in `uncontrolled_mapped_by_independent` (0 of 3 moved). The separate route to an *independent*
negative for these three — a hand-written host embedding an OpenZeppelin component (constructed, not
referenced-clean, needing the file-scoping rule settled), or the onchain tier — was **not attempted in
this increment**; the plan's feasibility section records why it has no unseen clean host today. Gate stays
**CLOSED**, independent recall stays **PROVISIONAL**.

**Post-scan edits.** After the scoring scan, the three source headers were reworded (comments only, to
drop over-stated wording); the files were re-scanned and produced identical findings at identical lines,
so the recorded outcomes are unchanged.
