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

The **wrong-label control** (in the result JSON; this is NOT the negatives null control the plan
requires, which is still outstanding) shows the class-level matcher is not perfectly specific:
under a wrong label such as `access_control` or `reentrancy` it would spuriously credit a hit on
these contracts. Read its `per_contract` list, not the aggregate, at this size. Either way the
match stays PROVISIONAL and **no recall is published**. All findings are scoped to the target
modules (`side_entrance_lender_pool::…`, `puppet_pool::…`); the inlined interface traits produced
no stray findings.

## Pending tiers — porting roadmap (P1 DONE above; P2–P5 facts are UNVERIFIED pending per-source checks)

Licenses, contract counts, and Cairo versions for the rows below are NOT yet confirmed; each must
be fetched and checked before any contract is admitted. Do not treat these as established.

| source | license (unverified) | Cairo ver (unverified) | target tier | status |
|--------|----------------------|------------------------|-------------|--------|
| crytic/building-secure-contracts (not-so-smart-cairo) | TBD — the Apache-2.0 seen was on the ARCHIVED Solidity repo `crytic/not-so-smart-contracts`, NOT the Cairo examples; must verify | Cairo 0 (likely) | ported | fetch + verify version & license |
| devnet0x/Starknet-Security-Challenges | TBD | TBD | ported / native-2x | verify version first |
| zkLend (amanusk/zklend_repro) | TBD | TBD | onchain | reproduce / extract victim contract |

## Real audit findings noted for later (not yet entries)

- **ScaleBit Starksport, FPR-2 "Centralization Risk" (Major)**: the `upgrade()` function lets
  ONLY the admin change the implementation — an *over-privileged owner / centralization* bug, a
  DIFFERENT class from CC-001's "no access control at all". The audited code is **Cairo 0**
  (`@external func upgrade(...)`). A faithful entry for this class would be a `ported`/`audit-repro`
  contract modeling admin over-privilege (e.g. no timelock), scored as its own class — tracked here
  so the distinction is not lost. Source: https://scalebit.xyz/reports/Starksport-Final-Audit-Report.pdf
