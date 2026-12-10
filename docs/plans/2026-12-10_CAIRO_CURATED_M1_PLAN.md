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
negatives control only access_control, itself a false positive, so this condition is not yet met).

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
      (progress: **16 labelled** — 3 smoke, 2 ported, 11 native-2x (9 evaluable + 2 no_compile);
      P1 + P3 landed, P2 = no independent contracts, P5 onchain blocked on toolchain, P4 pending.)
- [x] `cairo_curated_eval.py` produces per-class + overall recall with Wilson CIs, tier-separated.
      (native-2x v0.2: per-class access_control 2/2, bad_randomness 1/2, business_logic 0/5.)
- [ ] A paper-quality writeup of methodology + honest results (no curation toward detectable bugs).
- [x] Seed v0 pipeline working end-to-end.
- [x] Wrong-label control implemented + unit-tested (class-level matcher check, PROVISIONAL).
- [ ] **Negatives null control** (contracts with no real vulnerability) — SEED landed, still
      INSUFFICIENT: it does NOT open the recall-publication gate (rule 4/5). 12 negatives, three
      kinds never pooled: 4 referenced-clean devnet0x intros (only challenge3 exercises a surface —
      access_control, a tx-origin false positive) + 2 constructed-fixed (clean_for access_control /
      l1_l2_messaging) + 6 constructed-clean (NEG-007..012, covering the remaining mapped-detector
      classes reentrancy, arithmetic, unchecked_return, bad_randomness, array_span_misuse — the last
      has two, NEG-011 and the post-hoc NEG-012; each on the safe side of its detector, claim
      committed before scan except NEG-012 which is disclosed post-hoc). GATE FRAMING: 7 of 8 classes have a mapped
      detector; business_logic has NONE → uncontrollable by construction, outside the gate. The gate
      needs every mapped class controlled by an INDEPENDENT clean negative at a low FP rate; only the
      referenced negatives are independent and they control just ONE mapped class — access_control —
      which is itself a false positive (NEG-003 tx-origin; access_control also false-positives on the
      constructed-fixed NEG-005 via fix-induced unchecked-zero-owner). l1_l2_messaging is controlled
      only by the constructed-fixed NEG-006 (clean, not independent). The 6 constructed-clean
      negatives probe the rest: bad_randomness/reentrancy/unchecked_return clean (each with a
      demonstrated firing twin), and TWO over-fire FALSE POSITIVES — arithmetic (NEG-007:
      felt252-unsafe-arithmetic over-fires on a constant operand) and array_span_misuse (NEG-011:
      use-after-pop-front over-fires on a legitimate Span<u128> summed via pop_front). For
      array_span_misuse the detector is shown live by the CC-016 true positive and silent on the
      post-hoc clean NEG-012 (drain-and-count) — CC-016 fires / NEG-011 over-fires / NEG-012 silent
      marks its boundary; it skips felt252 pops by design. Being ours they are
      not independent, so uncontrolled_mapped_by_independent lists six of seven mapped classes. The native-2x independent recall (3 of 9
      evaluable; rate only in the JSON) stays PROVISIONAL.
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

## Independent-negative feasibility pass — VERIFIED BLOCKED (2026-12-10)

Goal: obtain INDEPENDENT (`referenced-clean`) negatives that EXERCISE the six still-uncontrolled
mapped classes on the safe side (reentrancy, arithmetic, unchecked_return, bad_randomness,
array_span_misuse, l1_l2_messaging). Only independent negatives open the gate; the constructed-clean
NEG-007..012 probe specificity but do not. A feasibility pass was run against external, audited or
reference Cairo 2.x code — not the devnet0x CTF (which is designed vulnerable, not clean on these
surfaces). Toolchain recorded: **caracal 0.3.0 (bundled Cairo 2.20.0); scarb 2.9.2 (cairo 2.9.2)**.

Enabling discovery (useful regardless): **caracal `detect` can target a whole Scarb project**, not
only a single `.cairo` file — it runs `scarb metadata` and, when it can, compiles the project
IN-PROCESS with the bundled 2.20 compiler. So audited libraries are reachable *in principle*. Three
concrete routes were attempted; each is blocked by a distinct **toolchain** wall (none is the Cairo
source, the licence, or the detector):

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
   locations; unscoped across the whole dependency graph). Observation only, NOT scored: even
   degraded it fired 66 `felt252-unsafe-arithmetic` across OZ's audited graph, directionally
   consistent with the NEG-007 over-fire — but unscoped and quality-caveated, so it grounds no claim.

3. **Single-file reference fixture from the Cairo compiler repo** — `starkware-libs/cairo` at the tag
   matching the bundled compiler (`v2.20.0`, `eea264f…`, Apache-2.0), e.g. the self-contained
   StarkGate `token_bridge.cairo`, which is an ideal l1_l2_messaging clean negative (its `#[l1_handler]`
   validates `from_address`; its `send_message_to_l1` pins the stored L1 recipient). BLOCKED: as a
   bare single file caracal uses a default edition under which the bundled 2.20 corelib exposes both
   `Zeroable` and `core::num::traits::Zero`, so `is_zero`/`is_non_zero` are ambiguous (`error[E2046]`)
   → `no_compile`. The fixture compiles only inside the compiler's own crate (`cairo_project.toml`,
   `edition = 2024_07`). Edition/prelude drift, not the Cairo code or the detector. (The devnet0x
   single files compiled only because their idioms happen to match caracal's default edition.)

Conclusion: with the pinned fork + the installed scarb 2.9.2, independent clean negatives for the
uncontrolled mapped classes are **not reachable** without a toolchain change — a scarb whose compiler
matches the bundle so a dependency-built target compiles in-process, or an edition-pinned single-file
path. That change is open-ended and was **deliberately not undertaken** (do NOT upgrade scarb, Rust or
snforge). So `uncontrolled_mapped_by_independent` stays at **6 of 7**, the gate stays CLOSED, and the
native-2x independent recall stays PROVISIONAL. The probes were diagnostic only (scratchpad; nothing
vendored or committed).

**Prerequisite for any future Scarb-project negative** (before trusting such a scan): harden
`cairo_curated_eval.detect()` so a caracal run whose stderr carries the `cannot compile … in-process`
/ `analyzing pre-built artifacts` NOTE is recorded as **not evaluable**, never as a clean (silent)
negative — the degraded fallback exits 0 with no source locations and must not be read as specificity.

Next: **P4 audit-repros** add VOLUME toward the ≥30 done-definition (disclosed hand-written tier; they
do NOT open the gate). The gate itself waits on a toolchain path for independent library scanning, or
a real-world onchain entry (zkLend v1, blocked on an old Cairo-1.x toolchain).
