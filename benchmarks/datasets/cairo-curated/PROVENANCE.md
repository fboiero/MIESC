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
Port is **syntax only** (per-file notes in `cairo_curated_labels.json → provenance.port_notes`):
`LegacyMap`→`Map` + storage access traits; `IERC20Dispatcher` stored as `ContractAddress` and
rebuilt on read; constructor takes `ContractAddress`; prelude imports dropped; minimal interface
subsets inlined; for puppet the reentrancy guard inlined as a bool flag and the unused private
`send_ether` dropped. The vulnerable logic is preserved.

Source for both: `credence0x/cairo-damn-vulnerable-defi` @ `0c807a25d9cb4ac042b0376d74d1f66012f62824` (MIT).
At that SHA the Cairo port contains exactly **2** challenge contracts (not the ~15 of the Solidity
original); `free_rider` and `safe_miners` exist earlier in git history but were removed before HEAD.

| id | file | class | compiles @2.20 | Caracal result (2026-12-10) | note |
|----|------|-------|----------------|-----------------------------|------|
| CC-003 | ported/vulnerable/side_entrance_lender_pool.cairo | business_logic (flash-loan accounting) | yes (exit 0) | **class MISSED (expected)** | Fired `reentrancy-events`, `unchecked-transfer`, `unused-return`, `unchecked-zero-owner` — adjacent noise; none is the flash-loan-accounting bug. Original: `src/contracts/challenges/side_entrance/side_entrance_lender_pool.cairo` |
| CC-004 | ported/vulnerable/puppet_pool.cairo | business_logic (oracle price manipulation) | yes (exit 0) | **class MISSED (expected)** | Fired `reentrancy` / `reentrancy-benign` / `reentrancy-events` / `unchecked-zero-owner`; the static detector does not model the inlined guard, and none of these is the spot-oracle bug. Original: `src/contracts/challenges/puppet/puppet_pool.cairo` |

Both MISSES are the published result (honesty rule 6): static analysis does not model cross-call
accounting or oracle trust. Note that neither contract is "clean" to Caracal — both emit
reentrancy/unchecked findings, which is why the **null control** matters: under a wrong label
(access_control or reentrancy) the class-level matcher would spuriously credit a hit on these.
The 2026-12-10 run measured a spurious-hit rate of 0.21 (6/28 wrong-label trials), so the match
stays PROVISIONAL and no recall is published. All findings are scoped to the target modules
(`side_entrance_lender_pool::…`, `puppet_pool::…`); the inlined interfaces/guard produced no stray
findings.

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
