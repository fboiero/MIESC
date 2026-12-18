#!/usr/bin/env python3
"""Pre-registration eligibility artifact for the OZ-overlay clean controls (the v0.4 null).

Genuine PRE-REGISTRATION means committing a silence prediction BEFORE the code is analysed. The
route-B scoring scan (results/cairo-curated/2026-12-12_negatives-null-control-v5.json) compiled the
WHOLE OpenZeppelin v0.20.0 graph in-process, so every component it monomorphized is already OBSERVED
and can only be scored CONFIRMATORILY, never pre-registered. The only components still pre-registrable
are those NO host in the overlay embeds -- the genuinely UNSEEN remainder.

This script re-derives that remainder from the pinned OZ checkout and asks the decisive question:
does any unseen component exercise one of the three mapped detector SURFACES? A clean control is
only meaningful on the detector's risk surface (a contract that never touches the surface is
irrelevant to the detector, not a controlled negative -- vacuity, not specificity). The three mapped
detectors each REQUIRE one of two primitives:

    bad_randomness   (block-values-for-randomness)         -> a block getter
    unchecked_return (unused-return / unchecked-transfer)  -> an external/dispatcher call
    reentrancy       (reentrancy / -benign / -events)      -> an external/dispatcher call

So "no block getter AND no external call" in every unseen component == none of the three classes is
pre-registrable from OZ v0.20.0. The script PRINTS that finding and EXITS NON-ZERO if it is ever
falsified (a future OZ bump adds an unseen component that does touch a surface -> a real
pre-registration target would then exist and this null would need revisiting).

Read-only: it never writes into the checkout or the fetch cache. Usage:

    python enumerate.py [/path/to/a/fetched/oz-v0.20.0/checkout]

With no argument it fetches (or reuses) the pinned commit through the scorer's own machinery.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(ROOT / "benchmarks"))
import cairo_curated_eval as ev  # noqa: E402

OZ_REPO = "https://github.com/OpenZeppelin/cairo-contracts"
OZ_COMMIT = "7756fd1de2b4ebd239fa6e372d75535cea02e5e5"  # == tag v0.20.0 (verified), MIT

# Detector-surface primitives (kept identical to the manual enumeration behind the v0.4 null).
BLOCK_GETTER = re.compile(r"get_block_timestamp|get_block_number|get_block_info|get_execution_info")
EXTERNAL_CALL = re.compile(r"Dispatcher|call_contract|library_call")
COMPONENT_ATTR = "#[starknet::component]"
MOD_COMPONENT = re.compile(r"\bmod\s+(\w+Component)\b")
EMBED_PATH = re.compile(r"path:\s*(\w+Component)")


def _checkout(argv: list[str]) -> Path:
    if len(argv) > 1:
        p = Path(argv[1])
        if not p.exists():
            sys.exit(f"checkout path does not exist: {p}")
        return p
    # No overlay key -> resolve_target returns the raw checkout root (fetching if absent).
    target, err = ev.resolve_target({"fetch": {"repo": OZ_REPO, "commit": OZ_COMMIT, "path": "."}})
    if err or target is None:
        sys.exit(f"could not obtain OZ checkout: {err}")
    return target


def _library_components(oz: Path) -> dict[str, str]:
    """Map ComponentName -> source file (relative), for every library component (excludes mocks)."""
    out: dict[str, str] = {}
    for f in sorted((oz / "packages").rglob("*.cairo")):
        if "test_common" in f.parts:
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        if COMPONENT_ATTR not in text:
            continue
        for name in MOD_COMPONENT.findall(text):
            out[name] = str(f.relative_to(oz))
    return out


def _embedded(oz: Path) -> set[str]:
    """Components embedded by any host in the overlay: the 5 scored mocks + every preset contract.

    Uses a multiline-safe `path: XComponent` match -- `component!()` macro args routinely wrap, and a
    single-line `component!(path:` regex silently misses them (the trap that first undercounted this).
    """
    hosts: list[Path] = [
        oz / "packages" / "test_common" / "src" / "mocks" / f"{m}.cairo" for m in ev.OZ_OVERLAY_MOCKS
    ]
    hosts += sorted((oz / "packages" / "presets" / "src").glob("*.cairo"))
    embedded: set[str] = set()
    for h in hosts:
        if h.exists():
            embedded.update(EMBED_PATH.findall(h.read_text(encoding="utf-8", errors="replace")))
    return embedded


def _unembedded_mocks(oz: Path) -> dict[str, str]:
    """The test_common mock HOST contracts that no scored overlay host includes. ``test_common`` is
    not a crate root, so these mocks are NOT compiled by the overlay -- their OWN contract code is
    unseen. A mock host can itself be a control (NEG-020 is the ReentrancyMock), so their own source
    must be surface-checked too, not only the library components they would embed."""
    mocks_dir = oz / "packages" / "test_common" / "src" / "mocks"
    out: dict[str, str] = {}
    for f in sorted(mocks_dir.glob("*.cairo")):
        if f.stem in ev.OZ_OVERLAY_MOCKS:
            continue
        out[f.stem] = str(f.relative_to(oz))
    return out


def _surface(text: str) -> tuple[bool, bool, str]:
    has_block = bool(BLOCK_GETTER.search(text))
    has_call = bool(EXTERNAL_CALL.search(text))
    surfaces = []
    if has_block:
        surfaces.append("bad_randomness")
    if has_call:
        surfaces.append("unchecked_return/reentrancy")
    return has_block, has_call, ", ".join(surfaces) if surfaces else "NONE"


def main() -> int:
    oz = _checkout(sys.argv)
    library = _library_components(oz)
    embedded = _embedded(oz)
    unseen = {name: rel for name, rel in library.items() if name not in embedded}
    unseen_mocks = _unembedded_mocks(oz)

    print(f"OZ checkout: {oz}")
    print(f"library components:            {len(library)}")
    print(f"embedded by a scanned host:    {len(embedded & set(library))}")
    print(f"unseen library components:     {len(unseen)}")
    print(f"unseen test_common mock hosts: {len(unseen_mocks)}")
    print()

    offenders: list[str] = []
    # Two unseen populations: library components no host embeds, and mock host contracts no scored
    # overlay host includes. Both are checked at FILE granularity (own source), the same level at
    # which NEG-016..021 are scoped. Function-level reach inside an embedded file is NOT assessed.
    for name in sorted(unseen):
        rel = unseen[name]
        has_block, has_call, tag = _surface((oz / rel).read_text(encoding="utf-8", errors="replace"))
        print(f"  UNSEEN component {name:<28} {rel}")
        print(f"                   block-getter={has_block!s:<5} external-call={has_call!s:<5} -> {tag}")
        if tag != "NONE":
            offenders.append(f"component {name} ({rel}) exercises {tag}")
    for name in sorted(unseen_mocks):
        rel = unseen_mocks[name]
        has_block, has_call, tag = _surface((oz / rel).read_text(encoding="utf-8", errors="replace"))
        print(f"  UNSEEN mock-host {name:<28} {rel}")
        print(f"                   block-getter={has_block!s:<5} external-call={has_call!s:<5} -> {tag}")
        if tag != "NONE":
            offenders.append(f"mock-host {name} ({rel}) exercises {tag}")

    print()
    if offenders:
        print("NULL FALSIFIED: an unseen component exercises a mapped detector surface, so a genuine")
        print("pre-registration target now exists. Revisit the v0.4 null:")
        for o in offenders:
            print(f"  - {o}")
        return 1

    print("NULL HOLDS: every genuinely-unseen OZ v0.20.0 file -- unseen library components AND unseen")
    print("test_common mock hosts -- touches NEITHER a block getter nor an external call, so none")
    print("exercises any of the three mapped detector surfaces. Every surface-exercising file is")
    print("embedded by a scanned overlay host (file-level; function-level reach inside embedded files")
    print("is not assessed here). Therefore bad_randomness, reentrancy and unchecked_return are NOT")
    print("pre-registrable from OZ v0.20.0 at file granularity -- a valid 'couldn't, and here is why'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
