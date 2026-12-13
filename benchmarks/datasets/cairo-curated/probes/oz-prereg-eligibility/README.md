# OZ-overlay pre-registration eligibility (the v0.4 null)

This probe answers one question: can the route-B OpenZeppelin-overlay clean controls be upgraded
from **confirmatory** to **pre-registered** — the only thing that could move the STRICT gate view —
for `bad_randomness`, `reentrancy`, `unchecked_return`?

**Answer: no, not from OZ v0.20.0.** And that is a result, not a failure — a valid
"couldn't, and here's why".

## Why pre-registration is blocked here

Genuine pre-registration commits a silence prediction **before** the code is analysed. But the
route-B scoring scan
(`results/cairo-curated/2026-12-12_negatives-null-control-v5.json`) compiled the **whole** OZ
v0.20.0 graph in-process, so every component it monomorphized is already **observed** — it can be
scored confirmatorily, never pre-registered. The only components still pre-registrable are those
**no host in the overlay embeds**: the genuinely *unseen* remainder.

## The decisive surface check

A clean control is only meaningful on the detector's **risk surface**. A contract that never touches
the surface is irrelevant to the detector, not a controlled clean negative (vacuity, not
specificity). Each mapped detector REQUIRES one of two primitives:

| class | detector slug(s) | required primitive |
|-------|------------------|--------------------|
| bad_randomness | `block-values-for-randomness` | a block getter (`get_block_*` / `get_execution_info`) |
| unchecked_return | `unused-return`, `unchecked-transfer` | an external/dispatcher call |
| reentrancy | `reentrancy`, `-benign`, `-events` | an external/dispatcher call |

`enumerate.py` re-derives the embedded vs. unseen split from the pinned checkout (multiline-safe —
`component!()` macro args wrap, and a single-line `component!(path:` regex silently undercounts, the
trap that first misled this analysis) and checks both primitives in every unseen component.

## Result (verified 2026-12-12, OZ `7756fd1` == tag v0.20.0)

- 29 library components; **25 embedded** by a scanned host (5 scored mocks + 6 presets; the governor
  mock alone directly wires all five governor extensions via `path:` entries).
- **4 unseen library components:** `ERC2981Component`, `ERC721ReceiverComponent`,
  `ERC1155ReceiverComponent`, `ERC721EnumerableComponent`.
- **14 unseen `test_common` mock hosts** (outside the scored set; `test_common` is not a crate root,
  so their own contract code was never compiled — a mock host can itself be a control, as NEG-020 is).
- All 4 components and all 14 mock hosts have **no block getter and no external call** → none
  exercises any mapped surface.

So every surface-exercising OZ file is embedded by a scanned host, and the unseen remainder is
off-surface. The three classes are not pre-registrable from this source.

**Scope caveat.** The check is at FILE granularity (the level NEG-016..021 are scoped). The scorer
analyses only the component functions a host actually calls (`cairo_curated_eval.py` line 65), so an
unseen surface *site* could in principle hide inside an otherwise-embedded file; that finer question
is not assessed here.

## Run

```
python enumerate.py [/path/to/a/fetched/oz-v0.20.0/checkout]
```

With no argument it fetches (or reuses) the pinned commit via the scorer's own machinery. It is
read-only. It **exits non-zero if the null is ever falsified** — i.e. if a future OZ bump introduces
an unseen component that does touch a surface, which would mean a real pre-registration target now
exists and this null must be revisited.

## Scope note

This bounds only what OZ v0.20.0 can provide. It says nothing about pre-registering clean controls
from a *different* independent source — that remains open (and, per the porting roadmap in
`../../PROVENANCE.md`, currently unsupplied: the onchain tier is toolchain-blocked and the other
surveyed sources are over-fires or non-portable write-ups). The STRICT gate for these three classes
therefore stays open, documented as a corpus limit rather than a detector result.
