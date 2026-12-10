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

## Pending tiers — porting roadmap (ALL facts below are UNVERIFIED pending per-source checks)

Licenses, contract counts, and Cairo versions are NOT yet confirmed; each row must be fetched and
checked before any contract is admitted. Do not treat these as established.

| source | license (unverified) | Cairo ver (unverified) | target tier | status |
|--------|----------------------|------------------------|-------------|--------|
| credence0x/cairo-damn-vulnerable-defi | MIT (repo page) | Cairo 1.0 era (README: Scarb 0.5.1 / cairo 2.0.1) | ported | to port → 2.20 |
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
