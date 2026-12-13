# cairo-curated — provenance

Per-contract origin, license, compile status, and authorship. Required for every entry: the
benchmark is only as defensible as its sourcing. Tiers are defined in
[`docs/plans/2026-12-10_CAIRO_CURATED_M1_PLAN.md`](../../../docs/plans/2026-12-10_CAIRO_CURATED_M1_PLAN.md).

## v0 seed (tier: smoke — harness smoke test, NOT counted toward recall)

These contracts were **written for this corpus** as minimal, constructed examples of a known
Cairo/Starknet vulnerability class, then scanned to validate the harness. They are NOT
reproductions of a specific audited contract, and NO recall is published for them.

| id | file | class | license | compiles @2.20 | authored by | class reference (verified) |
|----|------|-------|---------|----------------|-------------|-----------------------------|
| CC-001 | smoke/vulnerable/unprotected_vault_upgrade.cairo | access_control | AGPL-3.0 (this repo) | yes (verified 2026-12-10, exit 0, detectors fired) | MIESC (new) | Unprotected upgrade class: `replace_class_syscall` with no caller/owner check. Ref: Caracal `unprotected-replace-class` / `controlled-replace-class` detector semantics. (Constructed example, not a specific audit finding.) |
| CC-002 | smoke/vulnerable/unvalidated_l1_deposit.cairo | l1_l2_messaging | AGPL-3.0 (this repo) | yes (verified 2026-12-10, exit 0, detectors fired) | MIESC (new) | Trail of Bits "Not So Smart Contracts" (Cairo) — Unchecked from address in L1 Handler: https://github.com/crytic/building-secure-contracts/tree/master/not-so-smart-contracts/cairo/unchecked_from_address_in_l1_handler — "Make sure to validate the from_address, otherwise any L1 contract can invoke the annotated Starknet function." |
| CC-016 | smoke/vulnerable/array_use_after_pop.cairo | array_span_misuse | AGPL-3.0 (this repo) | yes (verified 2026-12-10, exit 0, `use-after-pop-front` FIRED at :26) | MIESC (new) | Starknet use-after-pop-front footgun: a `Array<u128>` emptied with `pop_front` then still emitted in an event. The real TRUE-POSITIVE case that triggers the detector, and the firing twin for NEG-011. Pattern ADAPTED (not copied) from the `bad` function in the detector's own fixture `tests/detectors/use_after_pop_front.cairo` of the Caracal fork (AGPL-3.0, same licence as MIESC — compatible; read at HEAD db75d06b, Cargo.toml version 0.3.0). |
| CC-017 | smoke/vulnerable/reentrant_withdraw.cairo | reentrancy | AGPL-3.0 (this repo) | yes (verified 2026-12-11, exit 0, `reentrancy` FIRED at :53+:55) | MIESC (new) | Classic reentrancy: `withdraw` reads `balance`, hands control to an external (untrusted) token via `IERC20Dispatcher.transfer`, writes `balance=0` only after — a re-entrant token drains the pool. Committed TRUE-POSITIVE and firing twin for NEG-009 (clean CEI withdraw). Minimal vulnerable counterpart of NEG-009 (reorder + drops its Withdrawn event; funding path elided, balance starts at zero so the live call reverts), NOT a one-change twin. Detector condition verified in `src/detectors/reentrancy.rs` (read before a non-safe external call + written after; `is_safe_external_call` = false for a plain dispatcher call). Incidental credited-outside-claim: unchecked-transfer/unused-return at :53, unchecked-zero-owner at :40. |
| CC-018 | smoke/vulnerable/unchecked_transfer_payout.cairo | unchecked_return | AGPL-3.0 (this repo) | yes (verified 2026-12-11, exit 0, `unchecked-transfer` + `unused-return` FIRED at :55) | MIESC (new) | Unchecked return: `payout` debits the caller's credit, then calls `IERC20Dispatcher.transfer` and drops the returned bool — a failed transfer loses the credit silently. Committed TRUE-POSITIVE and firing twin for NEG-010 (clean checked transfer). Minimal vulnerable counterpart of NEG-010 (drops its `assert(ok)` and adds a credit Map + debit + new signature; credit-seeding path elided, credit starts at zero so the live call only passes for amount 0), NOT a one-change twin. Detector condition verified in `src/detectors/unchecked_transfer.rs` + `unused_return.rs` (dispatcher transfer whose bool is dropped). Incidental credited-outside-claim: unchecked-zero-owner at :41. |
| CC-019 | smoke/vulnerable/block_randomness_lottery.cairo | bad_randomness | AGPL-3.0 (this repo) | yes (verified 2026-12-11, exit 0, `block-values-for-randomness` FIRED at :39, sole detector) | MIESC (new) | Bad randomness: `draw` derives the winning ticket from `pedersen(block_timestamp, block_number)` — sequencer-controlled, predictable. Committed TRUE-POSITIVE and self-contained firing twin for NEG-008 (clean timestamp deadline); same mechanism as the independent hit CC-006. Detector condition verified in `src/detectors/block_values_for_randomness.rs` (block-value source → hash/modulo sink with taint). No credited-outside-claim. |

**Pre-registration + post-scan edits (CC-017/018/019).** The three `.cairo` sources and their labels
(class + `expected_detector` + `expected_location`, no `outcome`) were committed BEFORE the scoring scan;
`outcome`/`firing_location_verified` were filled from `detected_findings` after it, in a separate commit.
After the scan the three source **headers were reworded (comments only)** to drop over-stated wording;
the files were re-scanned and produced **identical findings at identical lines**, so the recorded
outcomes are unchanged. Prior-knowledge disclosure: the reentrancy shape was known to fire from an
earlier scratchpad probe and NEG-009's silent result; unchecked-transfer from NEG-009's incidental
finding; block-values-for-randomness from the independent hit CC-006.

## v0.1 ported (tier: ported — code edited by us; counted separately, NOT in independent recall)

External, independently-authored vulnerable contracts ported Cairo 2.0.1 → 2.20. The bug and the
label come from the external source (Damn Vulnerable DeFi); the Cairo source was edited by us for
the pinned compiler. Upstream MIT license vendored at [`ported/LICENSE.dvd-cairo`](ported/LICENSE.dvd-cairo).
This is a **syntax + storage-representation port, NOT byte-for-byte** (per-file notes in
`cairo_curated_labels.json → provenance.port_notes`): `LegacyMap`→`Map` + storage access traits;
`#[external(v0)]`→`#[abi(embed_v0)]`; the event emit form updated; constants moved to `const`;
prelude imports dropped; minimal interface subsets inlined. The vulnerable logic is preserved, but
some edits were **our choices, not compiler-forced** — notably storing `IERC20Dispatcher` as a
bare `ContractAddress` (the original stored the dispatcher), the constructor taking
`ContractAddress` instead of `felt252`, inlining puppet's reentrancy guard as a bool flag in the
contract's own storage (the original used a separate guard contract), and dropping puppet's unused
`send_ether`. Those choices create findings the original would not have produced (see the
attribution below) — which is why the P2–P4 rule in the plan is **compiler-forced changes only**.

Source for both: `credence0x/cairo-damn-vulnerable-defi` @ `0c807a25d9cb4ac042b0376d74d1f66012f62824` (MIT).
At that SHA the Cairo port contains exactly **2** challenge contracts (not the ~15 of the Solidity
original); `free_rider` and `safe_miners` exist earlier in git history but were removed before HEAD.

| id | file | class | compiles @2.20 | Caracal result (2026-12-10) | note |
|----|------|-------|----------------|-----------------------------|------|
| CC-003 | ported/vulnerable/side_entrance_lender_pool.cairo | business_logic (flash-loan accounting) | yes (exit 0) | **class MISSED (expected)** | Original: `src/contracts/challenges/side_entrance/side_entrance_lender_pool.cairo` |
| CC-004 | ported/vulnerable/puppet_pool.cairo | business_logic (oracle price manipulation) | yes (exit 0) | **class MISSED (expected)** | Original: `src/contracts/challenges/puppet/puppet_pool.cairo` |

Both MISSES are the published result (honesty rule 6): static analysis does not model cross-call
accounting or oracle trust. Neither contract is "clean" to Caracal, and the findings split into
two kinds — this matters because for `ported` contracts a finding our edit introduced could, in
principle, turn a MISS into a false HIT (it did not here, since none maps to `business_logic`):

- **Original behaviour** (present in the Cairo 2.0.1 source): `unchecked-transfer` and
  `unused-return` (the pool ignores ERC20 return values); `reentrancy-events` (event emitted after
  the external call); `reentrancy-benign` on `deposits` written after the call in puppet.
- **Port-induced** (would NOT have fired on the original): `unchecked-zero-owner` on the
  constructor (CC-003 ×1; CC-004 ×2 of 3 — we store `ContractAddress` where the original stored a
  dispatcher; the 3rd, `uniswap_pair`, was a bare address upstream too), and the `reentrancy`
  findings keyed on storage var `entered` written in `guard_end` (CC-004 — our inlined guard lives
  in the contract's own storage, so the write-after-call is visible; the original's separate guard
  contract would not have shown it).

The **wrong-label control** (in the result JSON; this is NOT the negatives null control the plan's
gate needs, which is now seeded but still insufficient — most scored classes uncontrolled) shows
the class-level matcher is not perfectly specific:
under a wrong label such as `access_control` or `reentrancy` it would spuriously credit a hit on
these contracts. Read its `per_contract` list, not the aggregate, at this size. Either way the
match stays PROVISIONAL and **no recall is published**. All findings are scoped to the target
modules (`side_entrance_lender_pool::…`, `puppet_pool::…`); the inlined interface traits produced
no stray findings.

## v0.2 native-2x (tier: native-2x — external, UNMODIFIED, compiles @2.20; independent)

Nine contracts from **devnet0x Starknet Security Challenges Factory**
(`devnet0x/Starknet-Security-Challenges-Factory` @ `85b1e8f2bde2f2aad8d74f37b2cb0545a88394fc`),
Cairo 2.x (edition 2023_10). They are **independent** of us — a third party wrote them and we did
**not** edit a single line — and each **compiles UNMODIFIED on the 2.20 fork** (verified
2026-12-10, caracal exit 0). Several are faithful Cairo ports of OpenZeppelin Ethernaut levels.

**Stored BY REFERENCE, not vendored.** This upstream declares **no license** (GitHub API
`license = null`, no `LICENSE` file, no grant in the README — "open source" in prose is not a
redistribution grant), so its source is **never copied into this repo**. Each label carries a
`fetch` block (repo + pinned commit + path); `cairo_curated_eval.py` clones that commit into the
gitignored `.fetch-cache/` at eval time and scans from there. Reproducible via the SHA (verified
after fetch), license-clean (nothing redistributed). These are also **constructed CTF challenges**,
independent but not real-world onchain exploits — which is why the independent recall stays
PROVISIONAL (see below). Class is DERIVED BY US from the author's challenge description (quoted in
each label's `source`) plus, for the Ethernaut ports, the canonical Ethernaut classification and
the code mechanism — it is not a quoted Cairo-specific spec.

| id | challenge (upstream path) | class | Caracal result (2026-12-10) | why |
|----|---------------------------|-------|-----------------------------|-----|
| CC-005 | challenge4 GUESS A NUMBER | business_logic | **MISS (expected)** | answer readable from on-chain state; no detector |
| CC-006 | challenge6 GUESS RANDOM NUMBER | bad_randomness | **HIT** | entropy = `pedersen(block_number-1, block_timestamp)` |
| CC-007 | challenge9 FAL1OUT (Ethernaut Fallout) | access_control | **HIT (incidental)** | label = public `#[external(v0)]` "constructor" sets owner; but `tx-origin` fired on `isComplete`'s tx-origin check, a different site |
| CC-008 | challenge10 COIN FLIP (Ethernaut CoinFlip) | bad_randomness | **MISS** | entropy = `tx_info.transaction_hash`; detector misses tx-hash source |
| CC-009 | challenge11 TELEPHONE (Ethernaut Telephone) | access_control | **HIT** | auth on `account_contract_address != caller` (tx.origin analogue) |
| CC-010 | challenge12 VAULT (Ethernaut Vault) | business_logic | **MISS (expected)** | "private" storage readable on-chain; no detector |
| CC-011 | challenge13 NAUGHTY COIN (Ethernaut NaughtCoin) | business_logic | **MISS (expected)** | lockout bypassed via approve/transfer_from; no detector |
| CC-012 | challenge14 GOOD SAMARITAN (Ethernaut) | business_logic | **MISS (expected)** | error-driven full-balance drain; no detector |
| CC-013 | challenge5 GUESS SECRET NUMBER | business_logic | **MISS (expected)** | hash of a 1..5000 number, brute-forceable; no detector |

**Result: of the 9 scored challenges, all 9 compile and 3 are HIT. The independent recall rate
is PROVISIONAL and lives only in the result JSON — not a published headline.** Two further
challenges are recorded as `no_compile` (next paragraph); challenges 1–3 are intro stubs with no
bug and are not labelled. The per-class COUNTS are the real signal, and they are honest:

- **access_control — 2 of 2 caught.** Telephone (CC-009) is a DIRECT hit: Caracal's `tx-origin`
  detector fires on its tx.origin-analogue auth check. Fallout (CC-007) is an INCIDENTAL hit: the
  `tx-origin` detector fired on a tx-origin check in `isComplete`, NOT on the labelled
  fake-`#[external(v0)]`-constructor mechanism — right class, different code site.
- **bad_randomness — 1 of 2 caught.** CC-006 caught by `block-values-for-randomness` (block
  number/timestamp into a hash); **CC-008 CoinFlip MISSED** — that detector keys on block
  timestamp/number and did not fire on CC-008's `transaction_hash` entropy. A genuine detector gap.
- **business_logic — 0 of 5 (all MISS, expected)** — maps to no detector, by design.

**Excluded / no_compile (recorded, not hidden — honesty rule 3).** CC-014 (`challenge7_erc20`, the
VitaToken theft bug) and CC-015 (`challenge8_dex`, the InsecureDexLP drain) are labelled but their
source depends on sibling contracts and does **not** compile standalone on the fork (caracal exit
2); they are reported as `no_compile` and excluded from the recall denominator. Challenges 1–3
(DEPLOY / CALL ME / CHOOSE A NICKNAME) are intro exercises with no vulnerability and are not
labelled — they are, however, candidate material for the future **negatives null control**.

The figure stays provisional because (1) the **negatives null control** the plan's gate needs
exists only as an **insufficient SEED** — its independent negatives control four of seven mapped
classes (access_control, l1_l2_messaging, arithmetic, array_span_misuse) and **all four are false
positives** (the full per-kind picture, including the six constructed-clean negatives, is in the
null-control section below) — and (2) these are constructed CTF challenges, not
real-world onchain contracts. The
wrong-label control runs over all 14 compiled contracts (the spurious-hit rate is in the result
JSON); read its `per_contract` list, not the aggregate.

## Negatives null control (SEED — specificity; does NOT open the recall gate)

Contracts asserted to have NO vulnerability, so any class a negative is claimed clean for yet
Caracal still credits is a false positive. Stored in the labels file's separate `negatives` list
(never in the positive scoring path) and scored via `--neg-out` into a dated null-control result
file. **THREE kinds, reported separately and never pooled:** `referenced-clean` (independent
third-party contracts — the only kind that counts toward the gate's independence requirement),
`constructed-fixed` (our fixes of the smoke contracts — a specificity probe), and `constructed-clean`
(fresh clean contracts we wrote to exercise one class on the safe side of its detector — a
specificity probe). Of the eight corpus classes, **seven have a mapped Caracal detector**
(access_control, reentrancy, arithmetic, unchecked_return, l1_l2_messaging, bad_randomness,
array_span_misuse); **`business_logic` has NONE**, so it can never be credited and is UNCONTROLLABLE
by construction — it is reported under `classes_without_detector` and excluded from the gate.

| id | kind | source | surface (classes exercised) | result |
|----|------|--------|-----------------------------|--------|
| NEG-001 | referenced-clean | devnet0x challenge1 (deploy stub) @`85b1e8f2`, by reference | none | fires nothing |
| NEG-002 | referenced-clean | devnet0x challenge2 (CALL ME) | none | fires nothing |
| NEG-003 | referenced-clean | devnet0x challenge3 (CHOOSE A NICKNAME) | access_control | **false positive**: `tx-origin` fires though the tx-origin value guards nothing |
| NEG-004 | referenced-clean | devnet0x challenge7 deployer/checker | none | fires nothing |
| NEG-005 | constructed-fixed | fixed counterpart of CC-001 (owner-guarded upgrade); clean_for access_control | access_control | fix **silenced `unprotected-replace-class`**, but access_control (claimed clean) is **still credited** → false positive, via `controlled-replace-class` (caller-supplied class hash) + `unchecked-zero-owner` (**fix-induced**: our constructor's `owner` param is not zero-checked) |
| NEG-006 | constructed-fixed | fixed counterpart of CC-002 (from_address check); clean_for l1_l2_messaging | l1_l2_messaging, arithmetic | fix **silenced `unchecked-l1-handler-from`** → l1_l2_messaging clean (no false positive); `felt252-unsafe-arithmetic` persists but arithmetic was **never claimed clean** → recorded as credited-outside-claim, not a false positive, and arithmetic stays uncontrolled |
| NEG-007 | constructed-clean | internal felt252 counter `+ 1` (no user operand) | arithmetic | **FALSE POSITIVE** — `felt252-unsafe-arithmetic` fired on `counter + 1` even though the operand is a constant and no user parameter feeds it; the detector over-fires relative to its own description ("user-controlled params"). Pre-scan claim was "expected silent"; recorded as credited, NOT edited |
| NEG-008 | constructed-clean | block_timestamp used for a deadline comparison | bad_randomness | **clean** — silent; the detector does not fire on a timestamp used for a comparison (not hashed/modulo'd) |
| NEG-009 | constructed-clean | CEI withdraw (effects + event before the external call) | reentrancy | **clean for reentrancy** — no reentrancy-family finding (CEI holds). Outside the claim it fired `unchecked-transfer` + `unused-return` (a REAL gap: the withdraw does not check the transfer bool) and `unchecked-zero-owner` → credited-outside-claim, not false positives |
| NEG-010 | constructed-clean | ERC20 transfer with the returned bool asserted | unchecked_return | **clean** — no `unchecked-transfer`/`unused-return` (the bool is checked). `unchecked-zero-owner` fired on the constructor's token setter → credited-outside-claim (access_control), not a false positive |
| NEG-011 | constructed-clean | legitimate `Span<u128>` summed via pop_front, span not reused after the loop | array_span_misuse | **FALSE POSITIVE** — claimed silent, but `use-after-pop-front` FIRED (clean_span_sum.cairo:17). The detector counts the POPPED VALUE used in an arithmetic/function call as "using the span" (taint-linked); `let _x = *v + 1;` fires while `let _x = *v;` is silent — an over-fire on normal span consumption. Pre-scan claim was "expected silent"; recorded as credited, source NOT edited to change the verdict. Detector shown live by the CC-016 true positive |
| NEG-012 | constructed-clean (POST-HOC) | drains a `Span<u128>` with pop_front to COUNT elements; popped values never used in a computation/call, span unused after the loop | array_span_misuse | **TRUE NEGATIVE (silent)** — the clean counterpart of CC-016/NEG-011. Disclosed as post-hoc: the shape was validated by diagnostic probes before it was committed, so its "expected silent" claim is confirmatory, not pre-registered, and it is NOT independent evidence. Completes the boundary: CC-016 fires, NEG-011 over-fires, NEG-012 is silent — so the detector needs the popped value to reach a call/arithmetic |
| NEG-013 | referenced-clean (INDEPENDENT) | StarkWare Cairo-compiler test contract `contracts/token_bridge.cairo` (identity `'STARKGATE'`, a test fixture modeling the StarkGate bridge — NOT an audited production deployment) from `starkware-libs/cairo` v2.20.0 (`eea264f`, Apache-2.0), by reference; the single file does not compile alone, so scanned as the `cairo_level_tests` crate dir (its `cairo_project.toml`, edition 2024_07) in-process with source locations, findings scoped to the file | l1_l2_messaging | **FALSE POSITIVE** — `controlled-l1-message` fires on `send_message_to_l1` (:130) although the recipient is a governor-set storage value, not caller-controlled; the detector reports a "user controlled to_address" (the precise taint cause is not isolated — the recipient reaches the syscall through a `self` helper). The inbound `#[l1_handler]` is correctly clean (`unchecked-l1-handler-from` does NOT fire — from_address is asserted; the file-scope filter dropped no token_bridge finding). First INDEPENDENT control of l1_l2_messaging — and an over-fire, like NEG-003 for access_control. Also fires `reentrancy-events` (:123, event after an external call) → credited-outside-claim (clean claim scoped to l1_l2_messaging). Clean claim committed before the scoring scan; whole-crate exploratory scans ran earlier in the feasibility probe (disclosed in the plan). |
| NEG-014 | referenced-clean (INDEPENDENT) | StarkWare Cairo-compiler test contract `contracts/test_contract.cairo` from `cairo_level_tests` (`eea264f`, Apache-2.0), unmodified by reference; scanned as the crate dir, findings scoped to the file | arithmetic (surface also l1_l2_messaging) | **FALSE POSITIVE** — `felt252-unsafe-arithmetic` fires on `test`'s `x += 1` / `x + internal_func()` (a felt252 storage counter, NO entrypoint-parameter operand). INDEPENDENT reproduction of the NEG-007 over-fire: `felt252_overflow.rs` reports felt252 arithmetic even in its "not tainted by any parameter" branch. The predicted l1 finding (`unchecked-l1-handler-from` on `l1_handle`) did NOT fire, so l1_l2 is not credited. `unused-arguments` also fired (not a mapped class). Claim committed before the scan. |
| NEG-015 | referenced-clean (INDEPENDENT) | StarkWare Cairo-compiler account test contract `contracts/account.cairo` from `cairo_level_tests` (`eea264f`, Apache-2.0), unmodified by reference; scanned as the crate dir, findings scoped to the file | array_span_misuse | **FALSE POSITIVE** — `use-after-pop-front` fires on `__execute__`'s drain of `Array<Call>` (a struct array, which `use_after_pop_front.rs` skips only for `<felt252>` element types; lines 67-74), consumed in a loop and never reused. INDEPENDENT reproduction of the NEG-011 over-fire on a legitimate drain-and-consume. `unused-arguments` also fired. Claim committed before the scan. |

**Fixed selection rule for referenced-clean fixtures (NEG-014..015; NEG-013 predates the rule and satisfies it retroactively).** Not hand-picked: the candidate set is **every self-contained `.cairo` file directly under `cairo_level_tests/contracts/` (depth 1)**; a file is INCLUDED as a negative for a still-uncontrolled class iff **(a)** its SOURCE exercises that class's detector surface AND **(b)** a clean claim can be made from the source. Surface patterns (the sweep that bounds the include/exclude): felt252-typed `+ - * += -= *=` for `felt252-unsafe-arithmetic`; a `pop_front`/`pop_back`/`SnapshotPop` on a non-`<felt252>` array/span for `use-after-pop-front`; an unvalidated `#[l1_handler]` or a `send_message_to_l1`; a block value hashed/modulo'd for randomness; an external token call for unchecked return. Per-file include/exclude (20 depth-1 files):

| file | class exercised (safe side) | decision |
|------|-----------------------------|----------|
| token_bridge.cairo | l1_l2_messaging | **NEG-013** (predates the rule) |
| test_contract.cairo | arithmetic (felt252 counter, `x + internal_func()` at :54) | **NEG-014** |
| account.cairo | array_span_misuse (`Array<Call>` drain in `__execute__`) | **NEG-015** |
| erc20.cairo, ownable_erc20.cairo, mintable.cairo, multi_component.cairo, storage_accesses.cairo, with_erc20*.cairo | ERC-20 logic on u256 balances/allowances (in-file or via components); no felt252 arithmetic | excluded: no felt252 surface |
| hello_starknet.cairo | balance is usize (u32) | excluded: no felt252 surface, no non-felt252 pop |
| new_syntax_test_contract.cairo, upgradable_counter.cairo | counter is u128 | excluded: no felt252 surface (reentrancy surface in new_syntax noted below) |
| circuit_contract.cairo, max_entrypoint.cairo, minimal_contract.cairo, proxy.cairo, with_ownable*.cairo | none of the 5 surfaces | excluded: no surface |
| libfuncs_coverage.cairo | several (block value, pops, felt252) | excluded: 620-line kitchen-sink coverage file, not a clean single-purpose negative |

**Surface present but clean NOT asserted (condition (b) fails — asserting clean would select on predicted output):** the **reentrancy** surface exists — `new_syntax_test_contract.decrease_counter` calls `other_contract.decrease_allowed()` before its state write, and `token_bridge` emits `WithdrawInitiated` after the external burn (:123) — but neither is claimed clean (exploitability not settled). INCIDENTAL DISCLOSURE: an unscoped crate scan run to confirm the `unchecked-l1-handler-from` absence (see NEG-014) also showed `reentrancy-events` + `reentrancy-benign` firing on `new_syntax_test_contract:76`, so a future reentrancy negative drawn from it would be post-hoc — and it is not clean anyway. **bad_randomness** and **unchecked_return** have NO viable independent candidate in this crate, and that absence is bound to the surface patterns above (block-value hashed/modulo'd; external-token-call), not a claim that the classes are safe.

**Constructed-clean kind (NEG-007..012; NEG-012 is post-hoc).** Six fresh clean contracts covering the
five mapped-detector classes that no referenced or constructed-fixed negative yet controls (reentrancy,
arithmetic, unchecked_return, bad_randomness, array_span_misuse — array_span_misuse has two: NEG-011
and the post-hoc NEG-012). Each is written to CONTAIN the exact construct
its class's detector keys on, but on the safe side of that detector (derived from the fork's
detector descriptions: e.g. felt252 arithmetic only on user-controlled operands, block values only
when hashed/modulo'd). For NEG-007..011 the `.cairo` source, its `clean_for` claim and the slug it is
expected to keep silent were committed BEFORE the scan result, so they cannot be tuned to Caracal's
output; NEG-012 is the one exception — explicitly POST-HOC (its silent shape was known from diagnostic
probes before it was committed), disclosed as such and not counted as independent evidence.
These are OUR contracts and counts-only — they probe specificity but are **not independent**, so
they never open the gate on their own; they are reported under their own `constructed-clean` kind
and never pooled with the referenced or constructed-fixed negatives.

**Constructed-clean results (2026-12-10, `2026-12-10_negatives-null-control-v2.json`; the earlier
6-negative `...-null-control.json` and 11-negative `...-expanded.json` are left unchanged as prior
checkpoints — the expanded one describes the felt252 version of NEG-011, since superseded).** All
six compile. **Four are clean for their claimed class** (bad_randomness, reentrancy, unchecked_return,
and the post-hoc array_span_misuse NEG-012); **two (NEG-007, NEG-011) are over-fire false
positives**. (Both `...-expanded.json` and `...-v2.json` carry labels `version` v0.3 — the version
string predates the NEG-011 felt252→u128 source change and does not distinguish them; the current
file is `...-v2.json`, and the 16-label positive snapshot is `2026-12-10_positive-16label.json`,
while `2026-12-10_native2x-ref.json` predates CC-016 and is kept as the headline-recall reference.)

Each clean result is only meaningful if the detector it is clean against actually FIRES on an unsafe
twin. The twins (named so silence is not mistaken for a detector that never fires):

- **bad_randomness (NEG-008) — clean, twin CC-006 and now the committed CC-019** (both fire
  `block-values-for-randomness` on hashed block entropy; CC-019 = `pedersen(block_timestamp,
  block_number)`, verified 2026-12-11 at :39). Meaningful: the detector fires on the unsafe case,
  stays silent on a deadline comparison. CC-019 makes the twin self-contained (offline, no fetch).
- **reentrancy (NEG-009) — clean, twin now the committed CC-017** (`reentrant_withdraw.cairo`, which
  moves the external call before the `balance` write and drops NEG-009's event — a minimal vulnerable
  counterpart, not a one-change twin; fires `reentrancy` at :53+:55, verified 2026-12-11). Previously
  the twin was only an uncommitted scratchpad probe.
  Meaningful: fires on read-before-call/write-after, silent on the CEI order.
- **unchecked_return (NEG-010) — clean, twin now the committed CC-018** (`unchecked_transfer_payout.cairo`,
  a transfer whose returned bool is dropped after a debit; fires `unchecked-transfer` + `unused-return`
  at :55, verified 2026-12-11). Previously the twin was only NEG-009's incidental ignored transfer.
  Meaningful: fires when the bool is ignored, silent when it is asserted.
- **array_span_misuse (NEG-011) — FALSE POSITIVE; detector live, twin CC-016.** NEG-011 is legitimate
  clean code (sum a `Span<u128>` via `pop_front`, never reuse the span), yet `use-after-pop-front`
  fired on it. The firing twin is the committed smoke contract **CC-016**
  (`smoke/vulnerable/array_use_after_pop.cairo:26`): a u128 `Array` emitted after `pop_front` — the
  real footgun — which the detector correctly catches. So the detector is demonstrably live for
  non-felt252 types and catches the true bug (CC-016), but over-fires on normal consumption (NEG-011).
  The over-fire was isolated with one-variable probes (diagnostic, not committed): `let _x = *v;`
  (store only) is silent; `let _x = *v + 1;` (arithmetic on the popped value, discarded, not
  returned) FIRES; a loop counter not derived from the contents is silent. Per the detector source
  (`is_used_after_pop_front`), a statement counts as a use when it is a FunctionCall/syscall/Span
  construct whose args are tainted by the collection — the popped element is taint-linked to the
  span, so feeding it to the add libfunc trips it. So any real computation on popped data is flagged.
  **Why u128, not felt252:** `use-after-pop-front` SKIPS all felt252 `pop_front` by design — the
  detector source (`src/detectors/use_after_pop_front.rs` in the fork, read at HEAD
  `db75d06b`; behaviour confirmed against the installed caracal 0.3.0) drops felt252 pops because the
  compiler inlines `Serde::deserialize` (which pops felt252s) into every entrypoint wrapper and they
  cannot be told apart from user pops. An earlier felt252 NEG-011 was therefore a blind spot, not a
  clean control; it is the version recorded in the superseded `...-expanded.json`.

**NEG-007 is a FALSE POSITIVE and the headline result here:** `felt252-unsafe-arithmetic` fired on
`CleanInternalCounter::tick` — an internal `counter + 1` whose only operand is a constant. The full
finding message (read, not inferred from the slug) is *"...uses the felt252 operation
core::Felt252Add::add (...:19), which is not overflow/underflow safe"* — a blanket flag on felt252
addition with NO operand-source condition, whereas the one-line detector description in `caracal
detectors` says it keys on arithmetic "with user-controlled params". So the detector fires more
broadly than its description promises; it is the same detector (same impact/confidence) that CC-002
and NEG-006 fire on genuine user-controlled operands. The pre-scan claim (committed before the scan)
was "expected silent", so this is a genuine, undisguised over-fire the null control caught, not a
tuned result. Two clean contracts also tripped findings OUTSIDE their claim, honestly
recorded as credited-outside-claim rather than false positives: NEG-009 fired `unchecked-transfer` +
`unused-return` (a real gap — its withdraw does not check the transfer bool; left as-is, not edited
after the scan) and both NEG-009/NEG-010 fired `unchecked-zero-owner`, whose message confirms it is
the constructor's ContractAddress parameter written to storage without a zero-address check.

**Results — six-negative checkpoint (2026-12-10, `2026-12-10_negatives-null-control.json`; the
constructed-clean results below supersede this with twelve negatives).** All 6 compile. A class is
scored only where a negative both exercises it (`surface`) and is **claimed clean** for it
(`clean_for`); a credit on a class never claimed clean is recorded as *credited-outside-claim*, not
a false positive. Per controlled class:

- **access_control — controlled by two negatives (NEG-003, NEG-005), and both FALSE-POSITIVE.**
  NEG-003's `tx-origin` fires on a value that guards nothing; NEG-005, a properly owner-guarded
  upgrade, is still credited via `controlled-replace-class` + the fix-induced `unchecked-zero-owner`.
  So the one class with more than one clean negative false-positives on every one of them.
- **l1_l2_messaging — controlled by one negative (NEG-006), CLEAN.** The from_address check
  silenced `unchecked-l1-handler-from`; no false positive.
- **arithmetic — uncontrolled in this six-negative checkpoint.** NEG-006 exercises it but was never
  claimed clean for it, so its `felt252-unsafe-arithmetic` credit is credited-outside-claim, not
  scored. (In the expanded set below, the constructed-clean NEG-007 controls arithmetic — and
  false-positives on it.)

Both constructed fixes **did silence their targeted slug** (`unprotected-replace-class`,
`unchecked-l1-handler-from`) — positive evidence the detector responds to the fix. The lesson that
matters for the positives: the class-level matcher is noisy — a class can be credited by a detector
unrelated to the labelled bug, and the one class with two clean negatives false-positives on both —
which is exactly why the independent recall stays PROVISIONAL. The fixes were NOT edited after the
scan (commit-order evidence below).

**Disclosure (referenced negatives):** challenge1/2/3/7 were scanned during the native-2x pass
BEFORE being designated negatives. They carry no bug, so the designation rests on the source (and,
for challenge3, on reading the full file), not on the scan. **Commit order (constructed-fixed):**
NEG-005/006, their `.cairo` source, the clean claims and the expected-silenced slug were committed
BEFORE the null-control scan result, so the fixes were not tuned to Caracal's output. Full honesty:
an earlier, un-gated run of the scorer did execute `scan_negatives` on NEG-005/006 once before that
commit (its negatives path was not yet behind `--neg-out`); the scan output was not read (an
unrelated traceback in that invocation discarded it) and the path was then gated, but git cannot
prove a non-read, so it is disclosed here rather than asserted away.

**This seed is INSUFFICIENT and does not open the recall-publication gate.** The gate asks for every
mapped-detector class (seven of them) to be controlled by an **independent** clean negative at a low
false-positive rate. Only the referenced negatives are independent, and they control just ONE class
— `access_control`, which is itself a false positive (NEG-003). Every other mapped class is
controlled, if at all, only by a constructed (non-independent) negative: l1_l2_messaging by the
constructed-fixed NEG-006 (clean), and arithmetic / bad_randomness / reentrancy / unchecked_return /
array_span_misuse by the constructed-clean NEG-007..012 (three clean — bad_randomness, reentrancy,
unchecked_return; two over-fire false positives — arithmetic via NEG-007 and array_span_misuse via
NEG-011; and the post-hoc NEG-012, a clean true-negative for array_span_misuse whose silence is
meaningful because CC-016 fires the detector). So
`uncontrolled_mapped_by_independent` lists six of the seven mapped classes,
and the one that is covered false-positives. `business_logic` has no detector and is outside the gate by
construction. See the dated result file for the per-kind outcome. Note that `tx-origin` is a
noisy detector across the corpus: it fired on CC-007, CC-009 and CC-011 (positives) and on NEG-003,
and only CC-009 is the labelled mechanism — so 3 of those 4 `tx-origin` credits are incidental or
false, which is exactly why the access_control match stays provisional.

### v0.3 OZ-overlay referenced-clean negatives (NEG-016..NEG-021) — 2026-12-12

This increment adds **confirmatory** coverage for the three classes left uncontrolled above
— `bad_randomness`, `unchecked_return`, `reentrancy` — using **OpenZeppelin Contracts for Cairo
v0.20.0** (`7756fd1`, == tag `v0.20.0` verified via `git ls-remote --tags`; MIT). Scored
2026-12-12 (`results/cairo-curated/2026-12-12_negatives-null-control-v5.json`).

**The strict view is unchanged.** These controls are post-hoc (see Disclosures below), so they do
NOT count as pre-registered independent evidence. The scorer therefore reports both views, and the
STRICT one leads: `uncontrolled_mapped_by_independent_strict` still lists all three classes —
because the only non-overlay referenced-clean negatives are over-fires (NEG-003 from devnet,
NEG-013/014/015 from starkware), which control no mapped class cleanly. The overlay rows add an
INCLUSIVE, confirmatory view in which `uncontrolled_mapped_by_independent` is empty (each of the
three classes has an OZ-authored file that is observed clean and whose detector is proven live).
The scorer reports BOTH lists and derives no gate/verdict boolean from either; whether the inclusive
view should count toward opening the per-class gate is **Fernando's call**, not something this
increment asserts, and the earlier M1-limit note still stands. Either way the gate stays PROVISIONAL:
the four pre-existing false-positive controls (NEG-003, NEG-013/014/015) plus NEG-021 make five FP
controls in all, so the low-false-positive-rate requirement is still unmet — and, for `reentrancy`,
the false-positive rate on OZ is simply **unknown** (see the reentrancy observations below).

Of the six overlay rows, **five are observed clean** (three for `bad_randomness`: NEG-016/017/018;
one each for `unchecked_return`: NEG-019, and `reentrancy`: NEG-020) and **one is a false positive**
(`unchecked_return`, NEG-021). "Clean" here means the CLAIMED slug is silent at the file; several
clean rows fire OTHER detectors, credited outside the claim (table below).

**Why an overlay.** These controls are OZ library **components** (`#[starknet::component]`), generic
over the host state, so caracal only sees their bodies once a `#[starknet::contract]` HOST embeds
them. OZ ships a Scarb workspace and no `cairo_project.toml`. The scorer (`fetch.overlay == "oz"` →
`_build_oz_overlay`) synthesizes, at the fetched checkout ROOT, a `cairo_project.toml` (caracal
prefers it over the sibling `Scarb.toml` — verified; and crate roots must be at/under the manifest
dir, because `../` roots make caracal drop `locations[].file` entirely) plus an `_oz_host` crate
built from OZ's OWN `test_common/src/mocks/{votes,governor,timelock,multisig,security}.cairo`,
**copied verbatim out of the checkout** (no upstream file is modified). caracal compiles the whole
graph in-process with the bundled 2.20.0 compiler (well within the scorer's 420 s detect timeout);
findings are scoped to each negative's `contract_file`.

**Fixed selection rule.** Among the OZ governance+security code reachable from those five mock
hosts, a file is a clean control for class C iff **(1)** its source exercises C's detector surface,
**(2)** it handles that surface on the detector's SAFE side (a code property stated per line), and
**(3)** the detector is proven LIVE at the relevant function by a controlled injection — inserting
the vulnerable form makes the mapped slug fire there (so silence is meaningful, not un-analysed
code). Every `get_block_timestamp`/`get_block_number`/`get_block_info`/`get_execution_info` site in
governance was enumerated (11 sites, 6 files); none flows a block value into a hash/modulo, and
`block-values-for-randomness` fires at NO overlay site in the scan (it only fires under injection),
so `bad_randomness` is the cleanest story — three clean rows, zero fires. Three UNCLAIMED
block-timestamp getter sites (governor_votes:44, governor_votes_quorum_fraction:86,
governor_timelock_execution:171) meet clauses 1–2 (the timestamp is used as a clock / stored, not
hashed) but clause 3 was not run for them, so they back no claim. For `unchecked_return`, `governor_votes.cairo` is the only file
**claimed** clean (NEG-017/018 also show no `unused-return`, but they are claimed for
`bad_randomness`, not here). `governor_timelock_execution.cairo` meets the same code property as
governor_votes — caracal fires `unused-return` on none of its dispatcher calls, only on the `==` at
:105 — yet that over-fire makes it an FP control (NEG-021), not a clean one. Note `unused-return`
ALSO fires at `account/src/utils/signature.cairo` and `token/src/erc721/erc721.cairo`, which are
outside the enumerated governance+security scope and were not assessed; the OZ-wide `unchecked_return`
false-positive picture is therefore broader than NEG-019/021 alone.

| id | contract_file | clean_for | outcome (scoped scoring scan) |
|----|---------------|-----------|-------------------------------|
| NEG-016 | governance votes.cairo | bad_randomness | **CLEAN** — `block-values-for-randomness` SILENT. Outside claim: `reentrancy-benign`(:187), `reentrancy-events`(:187,:287,:293,:350), `unused-return`(:318,:322) → credited-outside-claim |
| NEG-017 | governance timelock_controller.cairo | bad_randomness | **CLEAN** — silent. Outside claim: `reentrancy-events`(:303,:334,:659) |
| NEG-018 | governance multisig.cairo | bad_randomness | **CLEAN** — silent. Outside claim: `reentrancy-events`(:427,:429) |
| NEG-019 | governance governor_votes.cairo | unchecked_return | **CLEAN** — `unused-return` SILENT (`get_votes` returns the dispatcher call in tail position). Outside claim: `reentrancy`,`reentrancy-events`(:65) |
| NEG-020 | `_oz_host` security.cairo (ReentrancyMock) | reentrancy | **CLEAN** — the reentrancy family SILENT. The direct `counter` is written before the external call; the one post-call write, `reentrancy_guard.end()` (substorage), goes unflagged. Outside claim: `felt252-unsafe-arithmetic` on felt252 add/sub in `count`(:99), `count_local_recursive`(:117), `count_external_recursive`(:130) |
| NEG-021 | governance governor_timelock_execution.cairo | unchecked_return | **FALSE POSITIVE** — `unused-return` FIRES at :105, which is `is_timelock_operation_done = operation_state == OperationState::Done` (finding message: "Return value unused … `OperationStatePartialEq::eq`"). The bool IS used in the next `if`/`else if`; the detector over-fires on the enum `==` comparison. The `unchecked_return` analogue of NEG-013/014/015 — an FP control, not an omission |

**Detector liveness (the proof that silence is clean).** For each clean row the mapped detector was
shown LIVE at the claimed function by a controlled injection — inserting the vulnerable form makes
the slug fire: `pedersen(block value)` → `block-values-for-randomness` at votes:316 /
timelock_controller:653 / multisig:335; a statement-position duplicate dispatcher call →
`unused-return` at governor_votes:65; moving the `counter` write AFTER the external call in
`ReentrancyMock.count_and_call` → `reentrancy-benign` at security.cairo:139-140. These five
injections are committed as a reproducible artifact at `probes/oz-overlay-liveness/inject_and_scan.py`
(it mutates a throwaway copy, never the fetch cache); all five fire (verified 2026-12-12). The
unmodified files are silent for those slugs (table above), so the silence is genuine, not
un-analysed code.

**Reentrancy: NEG-020 is one specificity control, NOT a false-positive rate.** This is the weakest
of the three stories and must not be overstated. The scan fires the reentrancy family at many
overlay sites — `reentrancy` at 4 files, `reentrancy-benign` at 6, `reentrancy-events` at 9 (the 6
and 9 span governance plus `finance/vesting` and `utils/checkpoint`; e.g. votes: external call at
:187 then event emits at :287/293/350 and checkpoint writes in `checkpoint.cairo`). **None of those
fires has been assessed against clauses 1–2**, so whether each
is a true positive or an over-fire is unknown, and the OZ-wide reentrancy false-positive rate is
therefore **unknown**. What NEG-020 establishes is narrow and real: on `ReentrancyMock` the family
is silent, and injection proves the detector live on its direct `counter` — i.e. one OZ-authored
safe contract where the family does not over-fire. That is a valid specificity control; it is not
evidence that the family rarely over-fires on OZ at large. (An earlier throwaway two-crate probe,
since deleted, had suggested the family was blind to component substorage; the scan refutes that, so
the probe is disclosed and not relied on.) `TimelockAttackerMock` is also family-silent but is not
added as a row because clause 3 was not run for it.

**Disclosures.** These controls are **CONFIRMATORY, not pre-registered** (the NEG-012 precedent):
the detector-liveness injections and the scoring scan were run as part of this increment, so each
claimed slug's silence was OBSERVED, not committed-before-scan. They are therefore not independent
evidence for the strict gate — only confirmatory coverage; independence (OZ-authored, unmodified)
and the injection liveness still make them meaningful specificity controls. Earlier peeks are also
disclosed: the ~45 KB ingestion-probe stdout was deleted unread; the path-format test printed an
aggregate count (21 findings / 4 files) with no detector→file mapping; the first overlay compile
check surfaced `unused-return` at `governor_timelock_execution.cairo:105`, which is exactly NEG-021.
Clean basis throughout: OZ's own reference components/mocks plus our reading — weaker than an audit.

### v0.4 pre-registration eligibility — the OZ null — 2026-12-12

We asked whether the v0.3 overlay controls could be upgraded from **confirmatory** to
**pre-registered** — the one change that could move the STRICT gate view for `bad_randomness`,
`reentrancy`, `unchecked_return`. The answer, with reproducible evidence, is **no — not from OZ
v0.20.0.** No labels, scores, or existing artifacts change; this records a corpus limit.

**Why it is blocked.** Genuine pre-registration commits a silence prediction BEFORE the code is
analysed. The v5 scoring scan compiled the WHOLE OZ graph in-process (project-wide), so every file
embedded by a scanned host already appears in that finding set at FILE level and can only be scored
confirmatorily. (Scope caveat: the scorer analyses only the component functions a host actually calls
— line 65 of `cairo_curated_eval.py` — so an unseen surface *site* could in principle hide inside an
otherwise-embedded file. This null is bounded at FILE granularity, the same level NEG-016..021 are
scoped.) The only files still pre-registrable at that granularity are those NO scanned host embeds or
includes — the genuinely *unseen* remainder.

**The decisive surface check.** A clean control is only meaningful on the detector's RISK SURFACE; a
contract that never touches the surface is irrelevant to the detector, not a controlled negative
(vacuity, not specificity). Each mapped detector requires one of two primitives: `bad_randomness`
needs a block getter (`get_block_*` / `get_execution_info`); `unchecked_return` (`unused-return` /
`unchecked-transfer`) and the `reentrancy` family each need an external/dispatcher call. Enumerating
the pinned checkout (`7756fd1`) multiline-safely — `component!()` macro args wrap, and a single-line
`component!(path:` regex silently undercounts, the trap that first misled this analysis — gives: 29
library components, **25 embedded** by a scanned host (the 5 scored mocks + the 6 presets; the
governor mock alone directly wires all five governor extensions via `path:` entries), and **4
unseen library components**: `ERC2981Component`, `ERC721ReceiverComponent`,
`ERC1155ReceiverComponent`, `ERC721EnumerableComponent`. A mock host can itself be a control (NEG-020
is the `ReentrancyMock`), so the **14 `test_common` mock hosts outside the scored set** are checked
too — `test_common` is not a crate root, so their own contract code was never compiled and is also
unseen. All 4 unseen components and all 14 unseen mock hosts have **no block getter and no external
call**, so none exercises any mapped surface. Every surface-exercising file is embedded by a scanned
host.

Reproducible at `probes/oz-prereg-eligibility/enumerate.py` (read-only; exits non-zero if a future OZ
bump ever adds an unseen component or mock host that does touch a surface, i.e. if this null is
falsified).

**On the strict predicate.** The scorer splits strict vs. inclusive with `independent_strict =
[r for r in independent if not r.get("overlay_built")]`. Two written rationales for excluding the
overlay rows exist, and they are not identical: the scorer's CODE comment calls them "still
independent (component + host are both upstream, unmodified), but reached through extra machinery",
reported both ways "so the pre-existing strict picture stays visible"; the v0.3 prose above calls
them CONFIRMATORY (observed, not committed-before-scan). Whether a genuinely pre-registered overlay
row should ever count toward strict — and whether that would need a NAMED definition change (e.g. a
`pre_registered` field + a test) rather than today's `overlay_built` line — is **Fernando's call**,
not asserted here. It is moot for this increment: no pre-registrable target exists.

**Bottom line.** The STRICT gate for these three classes stays open, now documented as a **corpus
limit** (OZ v0.20.0 offers no on-surface unseen code), not a detector result. Pre-registering clean
controls from a *different* independent source remains open but currently unsupplied — see the
porting roadmap below (onchain tier toolchain-blocked; other surveyed sources are over-fires or
non-portable write-ups).

## Pending tiers — porting roadmap (P1 + native-2x DONE above; onchain still empty)

| source | finding (verified 2026-12-10) | target tier | status |
|--------|-------------------------------|-------------|--------|
| crytic/building-secure-contracts (not-so-smart-cairo) | **AGPL-3.0; write-ups only**, no portable `.cairo` contracts — 6 README classes with illustrative snippets; `unchecked_from_address` already = CC-002 | audit-repro (constructed) | not a porting source; constructed repros only, NOT independent |
| devnet0x/Starknet-Security-Challenges-Factory | **DONE** — 9 native-2x entries by reference (CC-005..CC-013); no license → not vendored | native-2x | **landed (v0.2)** |
| zkLend V1 Core (the real exploited Market; mirror `jhua1125/zklend-v1-core`, official repo 404) | BUSL-1.1 with Change Date 2025-04-27 **passed** → now MIT/Apache-2.0 (redistributable); exploited accumulator logic present. BUT **does not ingest on the 2.20 fork**: old Cairo 1.x crate (`use super::super as crate`) → caracal exit 101 (salsa dep-cycle panic) | onchain | BLOCKED on toolchain — needs an old Cairo-1.x caracal/toolchain, or a port (which forfeits "unmodified"/independence) |
| amanusk/zklend_repro | MIT; Starknet-Foundry **attacker PoC** that forks live mainnet — no vulnerable source in-repo | — | label/mechanism source only, not a scan target |

## Real audit findings noted for later (not yet entries)

- **ScaleBit Starksport, FPR-2 "Centralization Risk" (Major)**: the `upgrade()` function lets
  ONLY the admin change the implementation — an *over-privileged owner / centralization* bug, a
  DIFFERENT class from CC-001's "no access control at all". The audited code is **Cairo 0**
  (`@external func upgrade(...)`). A faithful entry for this class would be a `ported`/`audit-repro`
  contract modeling admin over-privilege (e.g. no timelock), scored as its own class — tracked here
  so the distinction is not lost. Source: https://scalebit.xyz/reports/Starksport-Final-Audit-Report.pdf
