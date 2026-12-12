# Cairo-curated benchmark corpus — Milestone 1 plan (Option C: seed v0 + porting roadmap)

- **Date**: 2026-12-10
- **Author**: Fernando Boiero <fboiero@frvm.utn.edu.ar>
- **Status**: ACTIVE — seed v0 landed; porting roadmap itemized for the grant
- **Grant**: Starknet Foundation, Milestone 1 (`benchmarks/datasets/cairo-curated/`, 30–50
  labelled real Cairo contracts + benchmark script + honest recall/FP). Prerequisite for
  M2 (≥90% recall on the M1 set).
- **Related**: `docs/plans/2026-11-10_CAIRO_CARACAL_POC_ADR.md` (fork @ Cairo 2.20 decision),
  `benchmarks/cairo_conformance.py` (why the Caracal-authored PoC fixtures are NOT a benchmark).

## Why Option C (and not "just build 30–50 now")

A feasibility pass (candidate table) established a hard constraint: the independent, labelled
Cairo vulnerability corpus that exists publicly is **almost entirely Cairo 0 / Cairo 1
(2022–2023)**, and the pinned Caracal fork bundles a **Cairo 2.20** compiler. Contracts that
do not compile under 2.20 cannot be scanned, so they cannot be scored.

Two failure modes were explicitly rejected:

1. **Circularity.** Reusing Caracal's own detector test suite (`examples/contracts/cairo/
   caracal_poc/`) makes recall true by construction. Those fixtures are EXCLUDED from the
   corpus (they remain a pipeline-conformance fixture only — see `cairo_conformance.py`).
2. **Padding.** Hitting "30–50" by writing contracts ourselves and scoring them as if they
   were an independent corpus would inflate recall. Hand-written material is a **separate,
   disclosed tier**, never mixed into the independent denominator.

Option C ships a small, genuine, end-to-end-working seed now, and turns the porting of older
independent corpora into an itemized, fundable deliverable instead of a hidden assumption.

## Tiers (provenance is recorded per contract; tiers are scored and reported separately)

| Tier | What | Independence | Counts toward "real independent recall"? |
|------|------|--------------|------------------------------------------|
| `audit-repro` | Minimal Cairo 2.x repro of a bug described in a PUBLIC audit report | bug + label external; code ours | No — disclosed hand-written tier |
| `ported` | External labelled contract (CTF/wargame/ToB) ported from Cairo 0/1 to 2.x | bug + label external; code edited by us | Partial — disclosed; original URL+commit recorded |
| `native-2x` | External contract already compiling under 2.20, unmodified | fully external | Yes |
| `onchain` | Real on-chain exploited contract (e.g. zkLend), where it compiles | fully external | Yes (expect many MISS — logic/econ) |

The headline recall number, when one is ever published, is computed on `native-2x` + `onchain`
only. `audit-repro` and `ported` are reported in their own rows and never folded into the
independent figure. No Cairo rate goes into README/MULTICHAIN/grant text until a dated result
file exists under `benchmarks/results/cairo-curated/`.

## Admission rules (fixed BEFORE any detector runs on a candidate)

1. Label (vulnerability class) is taken from the external source and written into
   `benchmarks/ground_truth/cairo_curated_labels.json` BEFORE the scan.
2. A candidate is `evaluable` only if it COMPILES under the pinned fork. Compile failures are
   kept in the denominator as status `no_compile` (their own category), never silently dropped.
3. Negatives = the patched commit of the entry where one exists (a `safe/` counterpart).
4. The match layer (finding → hit) uses Caracal's own OWASP taxonomy, imported live from
   `miesc.adapters.caracal_adapter.CaracalAdapter.DETECTOR_MAP` (no hand-maintained copy).
   This match is **class-level and PROVISIONAL**: an incidental finding of the right class
   still credits a hit, so a **null control** (contracts with no real vulnerability, to measure
   spurious class credits) is REQUIRED before any recall figure is published.
5. `caracal_poc`, `VulnerableVault.cairo`, `Modern2024Exploits.cairo` are development material
   and are EXCLUDED.

## Taxonomy (corpus class ← Caracal OWASP SC Top-10 2025 category)

| Corpus class | OWASP | Example Caracal detectors |
|--------------|-------|---------------------------|
| access_control | SC02 | tx-origin, unprotected-replace-class, controlled-deploy, unchecked-zero-owner |
| reentrancy | SC01 | reentrancy, read-only-reentrancy, reentrancy-events |
| arithmetic | SC03 | felt252-unsafe-arithmetic |
| unchecked_return | SC04 | unchecked-transfer, unused-return |
| l1_l2_messaging | Starknet | unchecked-l1-handler-from, controlled-l1-message |
| bad_randomness | SC06 | block-values-for-randomness |
| array_span_misuse | Starknet | use-after-pop-front |
| business_logic | (none) | — expect MISS; static analysis does not model protocol logic |

## Seed v0 (this increment) — harness smoke test, NO recall claimed

`smoke` tier only — two minimal Cairo 2.x contracts, each **constructed to exhibit** a known
vulnerability class (access_control via unprotected `replace_class_syscall`; l1_l2_messaging via
an `#[l1_handler]` that does not validate `from_address`, per Trail of Bits not-so-smart-cairo).
Because the contracts were written to be caught, this tier reports **detection counts only — no
recall, no Wilson interval**. Its purpose is to validate the measurement pipeline end-to-end
(compile under the fork → scan → class-map via the live adapter taxonomy → tier-separated report),
captured in `benchmarks/results/cairo-curated/<date>_seed.json`. A recall figure appears only once
`native-2x`/`onchain` entries exist AND every class with a mapped detector is controlled by an
independent clean negative at a low false-positive rate (the current null-control seed's independent
negatives control four of seven mapped classes — access_control, l1_l2_messaging, arithmetic, array_span_misuse — all four false positives, so this condition is not yet met).

## Porting roadmap to 30–50 (itemized grant deliverable)

Each row is a fundable unit of work. **P1, P2, P3 and P5 were VERIFIED by cloning each source at a
pinned SHA (2026-12-10); P4 remains an estimate.** The findings below replace the earlier
unverified projections.

**P1 is VERIFIED (2026-12-10)** by cloning the repo at a pinned SHA. The earlier "~15" was an
unverified projection of the Solidity DVD challenge count onto an incomplete Cairo port: at
`0c807a2` only **2** challenge contracts exist (`side_entrance`, `puppet`). `free_rider` and
`safe_miners` appear in git history but were removed before HEAD. The pools reach their
dependencies only through `#[starknet::interface]` dispatchers, so a self-contained port of each
pool (inlining the interface trait declarations it calls) compiles under the fork without the
~1.5k lines of Uniswap/ERC20 implementation — which also scopes Caracal findings to the labelled
target. DVD therefore contributes 2 `ported` contracts, not a volume backbone.

| # | Source | License | Contracts | From → to | Effort | Tier |
|---|--------|---------|-----------|-----------|--------|------|
| P1 | credence0x/cairo-damn-vulnerable-defi @ `0c807a2` | MIT | **2 (verified, landed)** | Cairo 2.0.1 → 2.20 | Med | ported |
| P2 | crytic not-so-smart-cairo (building-secure-contracts @ `0e67990`) | **AGPL-3.0 (verified)** | **0 portable** — write-ups only (6 README classes w/ snippets; `unchecked_from_address` = CC-002) | n/a | High | audit-repro (constructed only; NOT independent) |
| P3 | devnet0x Starknet-Security-Challenges-**Factory** @ `85b1e8f2` | **NONE declared (verified)** — not vendored, fetched by reference | **9 (verified, landed)** | Cairo 2.x, **unmodified** | Low (compiles as-is) | **native-2x (independent)** |
| P4 | Public audit findings (Nethermind, ChainSecurity, Consensys, ScaleBit) | per-report | ~8–12 (est.) | documented → minimal 2.x repro | Med | audit-repro |
| P5 | zkLend V1 Core (mirror `jhua1125/zklend-v1-core`; official repo 404) | **BUSL-1.1 → MIT/Apache (change date 2025-04-27 passed)** | real exploited Market, **but exit 101 on the 2.20 fork** (old Cairo 1.x) | — | High (old toolchain, or a port that forfeits independence) | onchain — **BLOCKED on toolchain** |

**Status after this verification pass:** P1 (2 ported) + P3 (9 native-2x) have landed = 13
labelled contracts. P2 yields no independent contracts (write-ups only). P5's real onchain contract
does not ingest on the 2.20 fork. So the independent tier is populated **only** by P3 (constructed
CTF), and the **onchain tier is still empty** — the 30–50 volume and any real-world onchain entry
still need P4 and/or an old-toolchain path for zkLend v1. `amanusk/zklend_repro` (MIT) is an
attacker PoC forking mainnet: a label/mechanism source, not a scan target. Each entry records its
origin (URL + commit) in `PROVENANCE.md`; referenced entries vendor no source.

## Done-definition for M1

- [ ] ≥30 labelled contracts across tiers, each with recorded provenance and compile status.
      (progress: **19 labelled** — 6 smoke, 2 ported, 11 native-2x (9 evaluable + 2 no_compile);
      P1 + P3 landed, P2 = no independent contracts, P5 onchain blocked on toolchain, P4 pending.)
- [x] `cairo_curated_eval.py` produces per-class + overall recall with Wilson CIs, tier-separated.
      (native-2x v0.2: per-class access_control 2/2, bad_randomness 1/2, business_logic 0/5.)
- [ ] A paper-quality writeup of methodology + honest results (no curation toward detectable bugs).
- [x] Seed v0 pipeline working end-to-end.
- [x] Wrong-label control implemented + unit-tested (class-level matcher check, PROVISIONAL).
- [ ] **Negatives null control** (contracts with no real vulnerability) — SEED landed, still
      INSUFFICIENT: it does NOT open the recall-publication gate (rule 4/5). 13 negatives, three
      kinds never pooled: 5 referenced-clean (4 devnet0x intros — only challenge3 exercises a surface,
      access_control, a tx-origin false positive — plus NEG-013, the independent StarkGate token bridge,
      an l1_l2_messaging controlled-l1-message false positive) + 2 constructed-fixed (clean_for access_control /
      l1_l2_messaging) + 6 constructed-clean (NEG-007..012, covering the remaining mapped-detector
      classes reentrancy, arithmetic, unchecked_return, bad_randomness, array_span_misuse — the last
      has two, NEG-011 and the post-hoc NEG-012; each on the safe side of its detector, claim
      committed before scan except NEG-012 which is disclosed post-hoc). GATE FRAMING: 7 of 8 classes have a mapped
      detector; business_logic has NONE → uncontrollable by construction, outside the gate. The gate
      needs every mapped class controlled by an INDEPENDENT clean negative at a low FP rate; the
      referenced negatives are the only independent ones and they now control TWO mapped classes —
      access_control (NEG-003 tx-origin) and l1_l2_messaging (NEG-013 controlled-l1-message on the
      StarkGate bridge) — BOTH of them false positives (access_control also false-positives on the
      constructed-fixed NEG-005 via fix-induced unchecked-zero-owner; l1_l2_messaging is additionally
      controlled, clean, by the constructed-fixed NEG-006). The 6 constructed-clean
      negatives probe the rest: bad_randomness/reentrancy/unchecked_return clean (each with a
      demonstrated firing twin), and TWO over-fire FALSE POSITIVES — arithmetic (NEG-007:
      felt252-unsafe-arithmetic over-fires on a constant operand) and array_span_misuse (NEG-011:
      use-after-pop-front over-fires on a legitimate Span<u128> summed via pop_front). For
      array_span_misuse the detector is shown live by the CC-016 true positive and silent on the
      post-hoc clean NEG-012 (drain-and-count) — CC-016 fires / NEG-011 over-fires / NEG-012 silent
      marks its boundary; it skips felt252 pops by design. The constructed set being ours is not
      independent; independently, uncontrolled_mapped_by_independent now lists three of seven mapped
      classes (bad_randomness, reentrancy, unchecked_return) — the other four (access_control,
      l1_l2_messaging, arithmetic, array_span_misuse) are controlled by referenced negatives but all
      four are FALSE POSITIVES, so the gate's low-false-positive-rate clause is not met. The native-2x
      independent recall (3 of 9 evaluable; rate only in the JSON) stays PROVISIONAL.
      The wrong-label control does not substitute for this.
- [x] Porting roadmap P1 (DVD-cairo) landed: 2 external contracts ported to 2.20, both MISS (expected).
- [x] Roadmap P3 (devnet0x factory) landed: 9 independent native-2x challenges **by reference**
      (unlicensed upstream, not vendored), 9/9 compile unmodified, 3 HIT. First independent tier.
- [ ] A real-world **onchain** entry: zkLend v1 is redistributable now but needs an old Cairo-1.x
      toolchain to ingest (exit 101 on the 2.20 fork), or P4 audit-repros for volume.

### Porting rule for P2–P4 (learned from P1)

Port with **compiler-forced changes only**. In P1 some edits were our choices, not forced by the
2.20 compiler (storing a `ContractAddress` where the original stored a dispatcher; inlining the
reentrancy guard into the contract's own storage), and those choices made Caracal emit findings
(`unchecked-zero-owner`, guard-flag `reentrancy`) the original would not have. In P1 that was
harmless because none maps to the labelled `business_logic` class, so the MISS held — but for a
contract whose true class IS statically detectable, a port-induced finding of that class would be
a **false HIT** and inflate recall. So: prefer storing dispatchers as upstream did; keep guards/
helpers as the original structured them; and record every port-induced finding in `PROVENANCE.md`,
tagged, so hits can be audited.

## Independent-negative feasibility pass (2026-12-10) — route found; NEG-013 landed

Goal: obtain INDEPENDENT (`referenced-clean`) negatives that EXERCISE the still-uncontrolled mapped
classes on the safe side (reentrancy, arithmetic, unchecked_return, bad_randomness, array_span_misuse,
l1_l2_messaging). Only independent negatives open the gate; the constructed-clean NEG-007..012 probe
specificity but do not. The pass ran against external, audited or reference Cairo 2.x code — not the
devnet0x CTF (designed vulnerable, not clean on these surfaces). Toolchain recorded: **caracal 0.3.0
(bundled Cairo 2.20.0); scarb 2.9.2 (cairo 2.9.2)**.

Enabling discovery: **caracal `detect` can target a whole project**, not only a single `.cairo` file.
For a Scarb project it runs `scarb metadata`; for a plain Cairo project it reads `cairo_project.toml`
and compiles IN-PROCESS with the bundled 2.20 compiler, keeping source locations. Three routes were
attempted. Two audited-library routes are blocked by toolchain walls; the compiler-repo route WORKS
and produced the first independent l1_l2 negative (NEG-013). None of the walls is the Cairo source,
the licence, or the detector.

1. **Audited library scanned as a workspace member** — OpenZeppelin cairo-contracts v0.20.0
   (`7756fd1…`, MIT; pinned to `starknet = 2.9.1`, which the installed scarb 2.9.2 satisfies), e.g.
   `packages/access`. BLOCKED: the workspace graph pulls proc-macro **dev-dependencies**
   (`assert_macros`, `snforge_scarb_plugin`) that the bundled compiler cannot expand, so caracal
   cannot compile in-process; the scarb fallback then fails to even **build** `snforge_scarb_plugin
   v0.34.0` on this machine (`cairo-lang-filesystem 2.22.0` vs `salsa-macro-rules`: `error: no rules
   expected lru`). A Rust/salsa build wall, unrelated to the Cairo code.

2. **Audited library via a consumer manifest** (harness only — a `Scarb.toml` with OZ as a normal
   git dependency and NO dev-deps, an empty `src/lib.cairo`, so zero Cairo of ours is scanned) using
   `build-external-contracts` to compile OZ's own preset contracts (`ERC20Upgradeable`,
   `ERC721Upgradeable`, `AccountUpgradeable`, `VestingWallet`, `UniversalDeployer`). It compiled and
   caracal exited 0 with 79 findings — BUT stderr: `cannot compile this Scarb project in-process:
   build-external-contracts … only scarb can reproduce → analyzing pre-built artifacts instead —
   source locations are unavailable`. This is a **degraded** scan of scarb-built sierra, not a
   source-level analysis, so it is NOT evaluable against the honest-measurement bar (no source
   locations; unscoped across the whole dependency graph). DISCLOSURE: those 79 findings were VIEWED,
   so any later use of these OZ presets as negatives would be POST-HOC. No claim is drawn from them;
   in particular the felt252-unsafe-arithmetic count seen there is NOT reported as a result (the
   artifacts were built without the `inlining-strategy = "avoid"` / `sierra-replace-ids = true`
   settings the NOTE calls for, and only a degraded subset of the output is meaningful).

3. **Reference contract from the Cairo compiler repo — WORKS** — `starkware-libs/cairo` at the tag
   matching the bundled compiler (`v2.20.0`, `eea264f…`, Apache-2.0). The single file
   `cairo_level_tests/contracts/token_bridge.cairo` does NOT compile standalone (as a bare file
   caracal's default edition exposes both `Zeroable` and `core::num::traits::Zero`, so
   `is_zero`/`is_non_zero` are ambiguous — `error[E2046]`). But that was an edition artefact, not a
   wall: pointing caracal at the **crate directory** `cairo_level_tests/` (which carries a
   `cairo_project.toml`, `edition = 2024_07`) compiles the whole crate IN-PROCESS with source
   locations and no fallback NOTE. `--contract-path` does NOT scope the findings (it selects what to
   compile; the JSON still lists every contract), so the scorer scopes by each finding's
   `locations[].file` to the labelled `contract_file`. This is now **NEG-013**, the first INDEPENDENT
   negative controlling l1_l2_messaging — and it is a FALSE POSITIVE. The target is a StarkWare
   Cairo-compiler test contract (identity string `'STARKGATE'`, modeling the StarkGate bridge — it is a
   test fixture, not an audited production deployment): `controlled-l1-message` fires on its
   `send_message_to_l1` (:130) although the recipient is a governor-set storage value, not
   caller-controlled; the detector reports a "user controlled to_address" (the precise taint cause is
   not isolated — the recipient reaches the syscall through a `self` helper). The inbound `#[l1_handler]`
   is correctly clean (`unchecked-l1-handler-from` does NOT fire — from_address is asserted; confirmed
   the file-scope filter dropped no token_bridge finding). It also fires `reentrancy-events` (:123, event
   after an external call), credited_outside_claim since the label scopes its clean claim to
   l1_l2_messaging only. See `2026-12-10_negatives-null-control-v3.json`.
   **Pre-scan disclosure.** Whole-crate exploratory scans of `cairo_level_tests` (token_bridge included)
   ran during the feasibility probe BEFORE the NEG-013 claim was committed (`0466472d`); the aggregate
   finding count and one finding (`components/upgradable.cairo:35`, `controlled-replace-class`) were
   viewed. token_bridge's own two findings were not inspected until after the claim commit, but the
   crate's findings were not fully un-seen — so NEG-013's "committed before the scan" discipline is
   weaker here than for the constructed negatives, and any later negative drawn from a contract whose
   finding was already viewed (e.g. `upgradable`) is post-hoc, not pre-registered.

Result: the gate's `uncontrolled_mapped_by_independent` dropped **6 → 5 → 3 of 7** (NEG-013 took
l1_l2_messaging; NEG-014/NEG-015 took arithmetic and array_span_misuse). **bad_randomness, reentrancy,
unchecked_return** remain. Four mapped classes now have independent control — access_control (NEG-003),
l1_l2_messaging (NEG-013), arithmetic (NEG-014), array_span_misuse (NEG-015) — and **all four are FALSE
POSITIVES**: the independent false-positive rate is 4 of 4, the opposite of the gate's "low
false-positive rate" clause, so the gate stays CLOSED and the native-2x independent recall stays
PROVISIONAL (3/9, unchanged). NEG-014/NEG-015 independently reproduce the NEG-007 (felt252 arithmetic
on an untainted operand) and NEG-011 (`use-after-pop-front` on a legitimate drain) over-fires on
StarkWare compiler test fixtures — a genuine characterization of caracal's false-positive behaviour, which is
what this benchmark is for. The OZ library routes (1, 2) remain blocked without an open-ended toolchain
change; that change was **deliberately not undertaken** (do NOT upgrade scarb, Rust or snforge).

NEG-014 and NEG-015 were picked by a **fixed rule** over the depth-1 `contracts/` files of
`cairo_level_tests` (every self-contained `.cairo` exercising a still-uncontrolled class's detector
surface for which a clean claim can be made from the source); NEG-013 predates the rule and satisfies it
retroactively. Per-file include/exclude table and detector-source citations are in `PROVENANCE.md`. Detector surfaces verified in the caracal fork source (`db75d06`):
`felt252_overflow.rs` reports felt252 arithmetic even in its "not tainted by any parameter" branch (so
NEG-014 was expected to fire), and `use_after_pop_front.rs` (lines 67-74) skips only `<felt252>` element
pops, so account's `Array<Call>` drain is in scope (NEG-015). **Surface present but clean NOT asserted:**
the reentrancy surface exists (`new_syntax_test_contract` calls out before its state write; token_bridge
emits after its burn at :123) but is not claimed clean — a clean claim there would select on predicted
output. **bad_randomness/unchecked_return** have no viable independent candidate in this crate, an
absence bound to the grep surfaces (block value / external token call), not a safety claim.

Scorer hardening landed with NEG-013 (commits `0466472d`, follow-up): `detect()` treats the
pre-built-artifact fallback NOTE as not-evaluable (so a degraded scan is never read as a clean
negative), tolerates a stdout compile preamble; `scan_negatives` scopes a project scan's findings to
the negative's `contract_file` and now fails to `no_source` when that file is absent under the target
(a misspelt path would otherwise scope to zero findings and look clean). **Scoping limit:**
file-scoping only holds for a self-contained contract file — a finding located in a *component* the
contract pulls in (e.g. `components/upgradable.cairo`) has a different `locations[].file` and is
dropped, so this route credits only classes whose detector fires in the contract file itself.

The three classes still uncontrolled by an independent negative are **bad_randomness, reentrancy,
unchecked_return**. A corpus search (2026-12-10) WITHDREW the toolchain-wall verdict (OpenZeppelin
v0.20.0 does compile in-process) but did NOT find a registerable independent clean host for these three:

- **Known-compiling StarkWare fixtures (`starkware-libs/cairo`).** Detector surfaces re-swept against the
  detector source (`block_values_for_randomness.rs` fires only when a block timestamp/number is HASHED or
  reduced by MODULO — reading it for a deadline or comparison is clean; `unchecked_transfer.rs` on an
  external `.transfer`/`.transfer_from` call; `unused_return.rs` on any user-function call whose return is
  dropped; `reentrancy.rs` on a storage var read before an external call and written after;
  `reentrancy_events.rs` on an event emitted after an external call). Among the depth-1 `contracts/`
  files: no block value is hashed/reduced anywhere (bad_randomness surface present only in the excluded
  `libfuncs_coverage` and the `contract_tests` harness); an external `.transfer` call appears only in
  `erc20_test.cairo` (a test file), not in any depth-1 contract; the `unused_return` dispatcher/syscall
  surface sits only in contracts whose findings are already seen (test_contract/account came back clean
  for it but post-hoc) or already used. The reentrancy surface sits in test harnesses or `new_syntax`
  (which fires `reentrancy-events`, not clean); the six `#[starknet::contract]` files outside `contracts/`
  are **outside the rule's candidate set**, not scanned. No registerable candidate HERE.
- **Route 4 — plain `cairo_project.toml` over third-party source (OpenZeppelin v0.20.0): WALL WITHDRAWN,
  but no independent host.** Distinct from the Scarb walls (routes 1, 2): a hand-written manifest driving
  caracal's in-process bundled 2.20 compiler. A first manifest with `[crate_roots]` ALONE failed at
  `access/src/accesscontrol/accesscontrol.cairo:22:9` (`openzeppelin_introspection`, a sibling crate) with
  `error[E0006] Identifier not found` — that was an **incomplete-manifest bug on our side**, not an OZ or
  toolchain incompatibility. Adding per-crate dependency edges plus `experimental_features`
  (`negative_impls`), in the shape of StarkWare's own `tests/benches/staking/cairo_project.toml.template`,
  makes **OZ v0.20.0 compile in-process with 0 errors** (only a `corelib-internal-use` deprecation
  warning), with the `testing`/`test_common` dev-only crates and the `#[cfg(test)]` modules excluded. The
  wall verdict is therefore withdrawn. HOWEVER, the only non-test `#[starknet::contract]` host modules in
  the whole OZ v0.20.0 workspace are the five **presets** (erc20, erc721, erc1155, universal_deployer,
  vesting); everything else is components (no host → "Contract not found") or test mocks. Those presets
  are **post-hoc** (their findings were viewed in an earlier feasibility probe), so OZ yields NO unseen
  independent host for these classes. The manifest exists only as a scratchpad probe (not committed as
  benchmark harness).

So the toolchain is NOT the blocker, but no independent referenced-clean host is available for
bad_randomness/reentrancy/unchecked_return in either corpus: the StarkWare depth-1 contracts have no
clean surface, and OZ's only hosts are the post-hoc presets. Closing these classes needs a decision the
maintainer owns — either a **hand-written host contract** that embeds an OZ component on its safe side
(a CONSTRUCTED negative, not `referenced-clean`, and file-scoping to the host would drop the
component-located finding, so the scoping rule must be settled first), or the **onchain tier** (real
deployed Starknet contracts). **P4 audit-repros** still add VOLUME toward the ≥30 done-definition
(disclosed hand-written tier; they do NOT open the gate). A real-world onchain entry (zkLend v1) stays
blocked on an old Cairo-1.x toolchain. A negative drawn from `upgradable` would be post-hoc (its finding
was viewed in the feasibility probe) and is component-located, so file-scoping would not credit it.

## Update 2026-12-11 — committed TP firing twins landed (detector-boundary control, NOT independence)

Hand-written true-positive hosts were added for the **detector-boundary** side of these three classes
(this is the firing-twin route, distinct from the independence route discussed above, which embeds a
third-party component and was not attempted here). Three new `smoke` hosts were pre-registered (class +
expected_detector + site committed BEFORE the scan) and then scanned with the local caracal 0.3.0,
each verified from
`detected_findings` at the pre-registered site (`benchmarks/results/cairo-curated/2026-12-11_smoke-tp-boundary.json`):

- **CC-017** `reentrant_withdraw.cairo` → `reentrancy` FIRED at :53+:55 (twin of NEG-009).
- **CC-018** `unchecked_transfer_payout.cairo` → `unchecked-transfer` + `unused-return` FIRED at :55 (twin of NEG-010).
- **CC-019** `block_randomness_lottery.cairo` → `block-values-for-randomness` FIRED at :39, sole detector (twin of NEG-008; same mechanism as the independent hit CC-006, now self-contained offline).

Each reproduces the vulnerable pattern Caracal keys on (the detector-triggering construct, with the
deposit/funding path elided exactly as in its clean twin — these are minimal reproductions, not fully
exploitable deployments) and is a *minimal vulnerable counterpart* of its clean negative (not a
one-change twin — each adds/removes more than one line). With these, **six of the seven mapped classes**
now have a committed labelled TRUE-POSITIVE (all but `arithmetic`, which fires only incidentally), and
reentrancy/unchecked_return/bad_randomness each a committed **TP/TN boundary pair** (CC-016/NEG-012
model). **Two numbers, kept separate:**

1. **Independent-negative gate: UNCHANGED — 0 of 3 uncontrolled classes moved.** These hosts are OURS
   (`smoke`, counts only), not independent, so `uncontrolled_mapped_by_independent` still lists
   bad_randomness/reentrancy/unchecked_return, the gate stays at 4 of 7 (all FP) and CLOSED, and the
   native-2x independent recall stays PROVISIONAL (3/9). No recall figure is published. The separate
   route to an *independent* negative for these three — the component-embedding host (constructed, not
   referenced-clean, needing the file-scoping rule settled) or the onchain tier — was **NOT attempted in
   this increment**; the feasibility section above records why neither corpus yields an unseen clean host
   today.
2. **Detector-boundary control (constructed): closed for all 3.** Independently of the gate, each
   detector now has a committed TP/TN pair for reentrancy, unchecked_return and bad_randomness: it FIRES
   on the vulnerable counterpart and is SILENT on the one constructed clean twin, verified against real
   output (a sensitivity + single clean-point check, NOT general specificity — the reentrancy family
   still credits its class incidentally on unrelated contracts). What is new per class: reentrancy gets its FIRST committed
   TP (previously only an uncommitted scratchpad probe); unchecked_return gets a DEDICATED TP (previously
   only NEG-009's incidental finding); bad_randomness's TP is REDUNDANT with the independent hit CC-006
   (added as a self-contained offline twin).
