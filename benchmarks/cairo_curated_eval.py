#!/usr/bin/env python3
"""Cairo-curated benchmark: per-class recall with Wilson 95% CI, tier-separated.

Scores the labelled Cairo corpus under ``benchmarks/datasets/cairo-curated/`` against the
pinned Caracal fork (bundled Cairo 2.20 compiler). This is the grant Milestone-1 benchmark
script; see ``docs/plans/2026-12-10_CAIRO_CURATED_M1_PLAN.md``.

Honest-measurement rules (enforced here, not just documented):
  * Labels (vulnerability class) come from ``benchmarks/ground_truth/cairo_curated_labels.json``
    and are fixed before scanning. This script never reads tool output to choose a label.
  * Recall + Wilson interval are published ONLY for the independent tiers (``native-2x`` +
    ``onchain``). The ``smoke`` tier (contracts written to exhibit a class, then scanned) and
    the ``ported`` tier (code edited by us) report detection COUNTS only, never a recall rate.
  * A contract that does not compile under the fork is reported as ``no_compile`` and is
    excluded from the recall denominator (the same way ``no_source`` is), never silently dropped.
  * The finding->class match uses Caracal's OWN OWASP taxonomy, imported live from
    ``miesc.adapters.caracal_adapter.CaracalAdapter.DETECTOR_MAP`` (no hand-maintained copy).
    The match is class-level and PROVISIONAL until every class with a mapped detector is controlled
    by an INDEPENDENT clean negative at a low false-positive rate (a null-control SEED now exists;
    constructed negatives probe specificity but are not independent, so the gate stays closed — see
    negatives_null_control's `uncontrolled_mapped_by_independent`; an incidental finding of the
    right class still credits a hit); see the plan document.

Why score ``caracal detect`` directly: the ground truth in
``examples/contracts/cairo/caracal_poc/expected_findings.json`` was captured the same way, and
MIESC's Cairo path adds only cross-tool dedup over Caracal's findings (no source-aware FP
heuristics fire on Cairo — see ``benchmarks/cairo_conformance.py``).

Caracal honest-error exit codes (relied on here): 0 = ran, no findings >= fail-on; 1 = findings;
2 = caracal failed (e.g. did not compile); 101 = panic.

Usage:
    python benchmarks/cairo_curated_eval.py \
        --out benchmarks/results/cairo-curated/$(date +%Y-%m-%d)_seed.json
    python benchmarks/cairo_curated_eval.py --caracal /path/to/caracal   # override binary
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # resolve `miesc` from the repo root without an install
LABELS = ROOT / "benchmarks" / "ground_truth" / "cairo_curated_labels.json"
DATASET = ROOT / "benchmarks" / "datasets" / "cairo-curated"
FETCH_CACHE = DATASET / ".fetch-cache"  # gitignored; referenced (non-vendored) sources land here
INDEPENDENT_TIERS = {"native-2x", "onchain"}

# --- OpenZeppelin overlay (fetch.overlay == "oz") -------------------------------------------------
# Some independent negatives are OZ library COMPONENTS (generic `#[starknet::component]` modules).
# A component is generic over the host contract's state, so its functions are only monomorphized —
# and therefore only SEEN by caracal — when a `#[starknet::contract]` HOST embeds it. OZ ships no
# `cairo_project.toml` (it is a Scarb workspace), so we synthesize one at the fetched checkout's
# ROOT (caracal prefers cairo_project.toml over the sibling Scarb.toml, verified) and add a host
# crate `_oz_host` built from OZ's OWN upstream test mocks (copied out of the checkout, never the
# other way round, so no upstream file is modified). The mocks instantiate the real component impls
# as OZ intends, but a component function no host actually calls is not analysed -- so a file's
# silence is only treated as "clean" where detector-liveness is shown independently (the committed
# injection artifact under probes/oz-overlay-liveness/). Findings are then scoped to each negative's
# ``contract_file`` (a ``packages/<pkg>/src/...`` path, exactly as caracal renders ``locations[].file``
# when the crate roots are at/under the manifest directory — ``../`` roots drop locations entirely).
OZ_OVERLAY_CRATES = {
    "openzeppelin": "src",
    "openzeppelin_access": "packages/access/src",
    "openzeppelin_account": "packages/account/src",
    "openzeppelin_finance": "packages/finance/src",
    "openzeppelin_governance": "packages/governance/src",
    "openzeppelin_introspection": "packages/introspection/src",
    "openzeppelin_merkle_tree": "packages/merkle_tree/src",
    "openzeppelin_presets": "packages/presets/src",
    "openzeppelin_security": "packages/security/src",
    "openzeppelin_token": "packages/token/src",
    "openzeppelin_upgrades": "packages/upgrades/src",
    "openzeppelin_utils": "packages/utils/src",
}
# OZ test mocks (test_common/src/mocks/<name>.cairo) used as HOST contracts. Each is snforge-free and
# embeds the components the negatives scope to; attacker/victim fixtures inside them land in the host
# crate's own path and are dropped by file-scoping to the component file.
OZ_OVERLAY_MOCKS = ("votes", "governor", "timelock", "multisig", "security")
OZ_HOST_CRATE = "_oz_host"


def _render_oz_manifest(crates: dict[str, str]) -> str:
    """Render a cairo_project.toml whose crate roots are all RELATIVE to the manifest directory
    (the checkout root). Mirrors the dependency-edge + experimental-features shape that compiles the
    whole OZ v0.20.0 graph in-process (every crate may import every other; the compiler prunes)."""
    lines = ["[crate_roots]"]
    lines += [f'{name} = "{rel}"' for name, rel in crates.items()]
    lines += ["", "[config.global]", 'edition = "2024_07"', ""]
    for name in crates:
        lines += [
            f"[config.override.{name}]",
            f'name = "{name}"',
            'edition = "2024_07"',
            f"[config.override.{name}.experimental_features]",
            "negative_impls = true",
            "associated_item_constraints = false",
            "coupons = false",
        ]
        for dep in crates:
            if dep != name:
                lines += [
                    f"[config.override.{name}.dependencies.{dep}]",
                    f'discriminator = "{dep}"',
                ]
    return "\n".join(lines) + "\n"


def _build_oz_overlay(dest: Path) -> tuple[Path | None, str | None]:
    """Turn a fetched OZ checkout into an in-process-compilable caracal target. Returns (root, None)
    on success. Idempotent and non-destructive: it only ADDS a root cairo_project.toml and an
    ``_oz_host`` crate; it never edits an upstream file (the mocks are copied OUT of the checkout)."""
    host = dest / OZ_HOST_CRATE / "src"
    host.mkdir(parents=True, exist_ok=True)
    mods = []
    for m in OZ_OVERLAY_MOCKS:
        up = dest / "packages" / "test_common" / "src" / "mocks" / f"{m}.cairo"
        if not up.exists():
            return None, f"oz overlay: upstream mock missing: {up.relative_to(dest)}"
        shutil.copyfile(up, host / f"{m}.cairo")  # copy INTO the host crate; upstream untouched
        mods.append(f"pub mod {m};")
    (host / "lib.cairo").write_text("\n".join(mods) + "\n")
    crates = dict(OZ_OVERLAY_CRATES)
    crates[OZ_HOST_CRATE] = f"{OZ_HOST_CRATE}/src"
    for _name, rel in crates.items():
        if not (dest / rel).exists():
            return None, f"oz overlay: crate root missing: {rel}"
    manifest = dest / "cairo_project.toml"
    # OZ ships a Scarb.toml, never a cairo_project.toml; writing one here is additive. Guard against
    # an unexpected upstream file so we never clobber one.
    if manifest.exists() and OZ_HOST_CRATE not in manifest.read_text():
        return None, "oz overlay: refusing to overwrite an upstream cairo_project.toml"
    manifest.write_text(_render_oz_manifest(crates))
    return dest, None


def resolve_target(lab: dict) -> tuple[Path | None, str | None]:
    """Resolve the .cairo file to scan for one label. Returns (path, error_note).

    A label is either VENDORED (``file`` relative to the dataset dir) or BY REFERENCE
    (``fetch`` = {repo, commit, path}). Reference entries exist so we can score external
    contracts we may NOT redistribute (e.g. an upstream with no license): the source is never
    copied into this repo. Instead the pinned commit is fetched into a gitignored cache and
    scanned from there, which stays reproducible through the SHA (verified after fetch) and
    license-clean (nothing vendored). A fetch failure (offline, SHA moved) becomes an explicit
    ``no_source`` row, never a silent drop.
    """
    fetch = lab.get("fetch")
    if fetch:
        repo, commit, rel = fetch["repo"], fetch["commit"], fetch["path"]
        dest = FETCH_CACHE / commit[:16]
        marker = dest / ".fetched"
        if not marker.exists():
            try:
                dest.mkdir(parents=True, exist_ok=True)

                def run(*a: str) -> None:
                    subprocess.run(a, check=True, timeout=300, capture_output=True)

                run("git", "init", "-q", str(dest))
                run("git", "-C", str(dest), "remote", "add", "origin", repo)
                # Fetch exactly the pinned commit; GitHub serves reachable SHAs.
                run("git", "-C", str(dest), "fetch", "-q", "--depth", "1", "origin", commit)
                run("git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD")
                marker.write_text(commit + "\n")
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
                # Leave no half-initialised clone behind, or the next run's `git init` /
                # `remote add` would fail against a dir that exists without the marker.
                shutil.rmtree(dest, ignore_errors=True)
                return None, f"fetch failed for {repo}@{commit[:12]}: {exc}"
        got = subprocess.run(
            ["git", "-C", str(dest), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
        ).stdout.strip()
        if got != commit:
            return None, f"commit mismatch at {dest}: wanted {commit[:12]}, got {got[:12] or '?'}"
        if fetch.get("overlay") == "oz":
            # Synthesize a root manifest + host crate so caracal can compile OZ's generic components
            # in-process; the scan target is the checkout root, and contract_file scopes the result.
            return _build_oz_overlay(dest)
        target = dest / rel
        return (target, None) if target.exists() else (None, f"referenced path missing: {rel}")
    if lab.get("file"):
        target = DATASET / lab["file"]
        return (target, None) if target.exists() else (None, "vendored file missing")
    return None, "label has neither 'file' nor 'fetch'"


def wilson_ci(hits: int, n: int, z: float = 1.96) -> list[float]:
    """Wilson score 95% interval for a binomial proportion (same method as the EVM evals)."""
    if n == 0:
        return [0.0, 0.0]
    p = hits / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    margin = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return [round(center - margin, 4), round(center + margin, 4)]


def owasp_to_class() -> dict[str, str]:
    """Build {detector_slug -> corpus_class} from the adapter's own OWASP taxonomy."""
    from miesc.adapters.caracal_adapter import CaracalAdapter

    prefix = {
        "SC01": "reentrancy",
        "SC02": "access_control",
        "SC03": "arithmetic",
        "SC04": "unchecked_return",
        "SC06": "bad_randomness",
    }
    out: dict[str, str] = {}
    for slug, meta in CaracalAdapter.DETECTOR_MAP.items():
        owasp = meta.get("owasp")
        if not owasp:
            continue  # info / code-quality detectors map to no vulnerability class
        if owasp.startswith("SC"):
            cls = prefix.get(owasp.split(":", 1)[0])
        elif "L1<->L2" in owasp:
            cls = "l1_l2_messaging"
        elif "Array/Span" in owasp:
            cls = "array_span_misuse"
        else:
            cls = None
        if cls:
            out[slug] = cls
    return out


def detect(caracal: str, path: Path) -> tuple[set[str], str, list[dict]]:
    """Run caracal on one .cairo file. Returns (detector_slugs, status, raw_findings).

    Compile status is decided by the EXIT CODE, never by whether stdout is empty: a contract
    that compiles cleanly with no findings exits 0 with ``[]`` on stdout and must count as a
    (empty) scan, not as a compile failure.

    The raw findings are returned so the caller can record WHERE each finding landed. Every
    curated file holds exactly one contract module (inlined interface traits have no bodies),
    so file-level == target-level scope here; the raw findings make that auditable and let a
    future multi-contract entry scope hits to the labelled element without guessing the schema.
    """
    try:
        proc = subprocess.run(
            [caracal, "detect", "--format", "json", str(path)],
            capture_output=True,
            text=True,
            timeout=420,  # a whole Cairo project (cairo_project.toml) can take minutes to compile
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return set(), "no_compile", []
    if proc.returncode in (2, 101):
        return set(), "no_compile", []
    err = proc.stderr or ""
    # When caracal cannot compile a project in-process it falls back to analyzing PRE-BUILT
    # artifacts (scarb-compiled sierra): source locations are unavailable and the result is
    # quality-caveated. That degraded mode must NEVER be read as a clean (silent) scan, so it is
    # treated as not-evaluable, the same bucket as a compile failure. (In-process runs print
    # "Compiling with Cairo/Scarb ..." but not these NOTEs.)
    if "analyzing pre-built artifacts" in err or ("cannot compile" in err and "in-process" in err):
        return set(), "no_compile", []
    out = proc.stdout.strip()
    if not out:
        return set(), "ok", []  # compiled, zero findings
    try:
        findings = json.loads(out)
    except json.JSONDecodeError:
        # Some project targets print a compile preamble on stdout before the JSON array; recover
        # by parsing from the first bracket rather than discarding an otherwise good run.
        start = out.find("[")
        try:
            findings = json.loads(out[start:]) if start >= 0 else None
        except json.JSONDecodeError:
            findings = None
    if not isinstance(findings, list):
        return set(), "no_compile", []  # unparseable output == unusable run
    return {f.get("detector") for f in findings if f.get("detector")}, "ok", findings


def recall_summary(rows: list[dict]) -> dict:
    """Recall over compiled contracts (hit/miss). no_compile is reported but excluded."""
    ev = [r for r in rows if r["status"] in ("hit", "miss")]
    hits = sum(r["status"] == "hit" for r in ev)
    return {
        "labeled": len(rows),
        "evaluable": len(ev),
        "no_compile": sum(r["status"] == "no_compile" for r in rows),
        "hits": hits,
        "recall": round(hits / len(ev), 4) if ev else None,
        "wilson95": wilson_ci(hits, len(ev)),
    }


def per_class_recall(rows: list[dict]) -> dict:
    out = {}
    for cls in sorted({r["class"] for r in rows}):
        out[cls] = recall_summary([r for r in rows if r["class"] == cls])
    return out


def counts_summary(rows: list[dict], note: str) -> dict:
    """Detection COUNTS only — no recall/CI. Used for tiers whose recall would mislead:
    ``smoke`` (contracts built to be caught) and ``ported`` (code edited by us)."""
    return {
        "labeled": len(rows),
        "class_detected": sum(r["status"] == "hit" for r in rows),
        "class_missed": sum(r["status"] == "miss" for r in rows),
        "no_compile": sum(r["status"] == "no_compile" for r in rows),
        "note": note,
    }


# Tier -> the note that explains why this tier reports counts instead of a recall rate.
COUNTS_TIER_NOTE = {
    "smoke": "harness smoke test (contracts written to be caught); recall is intentionally "
    "NOT computed for this tier",
    "ported": "ported tier (code edited by us from an external source); detection COUNTS only, "
    "never folded into the independent recall figure",
}


def wrong_label_control(rows: list[dict], all_classes: list[str]) -> dict:
    """Spurious-hit rate of the class-level matcher under WRONG labels.

    This is NOT the negatives null control the plan document requires (a run on contracts with
    no real vulnerability, to measure spurious class credits) — that control now exists only as an
    INSUFFICIENT SEED (see ``negatives_null_control`` / the ``negatives`` list); most classes are
    still uncontrolled. This is a weaker, complementary check in the spirit of
    ``evmbench_matcher_null_control``: for each compiled contract we ask how many of the classes
    it is NOT labelled with would still be credited as a hit (appear in its ``detected_classes``).
    A high spurious rate means the class-level match credits hits by chance. It runs over every
    compiled contract passed in (here: smoke + ported), and is only meaningful on an adequately
    sized, class-diverse set, so it is PROVISIONAL on the current corpus; see per_contract, not
    the aggregate rate, at this size.
    """
    ev = [r for r in rows if r["status"] in ("hit", "miss")]
    trials = spurious = 0
    per = []
    for r in ev:
        detected = set(r.get("detected_classes") or [])
        wrong = [c for c in all_classes if c != r["class"]]
        spur = sorted(c for c in wrong if c in detected)
        trials += len(wrong)
        spurious += len(spur)
        per.append({"id": r.get("id"), "true_class": r["class"], "spurious_classes": spur})
    return {
        "control_type": "wrong-label (NOT the negatives null control the plan requires, "
        "which exists only as an insufficient seed; see negatives_null_control)",
        "evaluable": len(ev),
        "wrong_label_trials": trials,
        "spurious_hits": spurious,
        "spurious_hit_rate": round(spurious / trials, 4) if trials else None,
        "per_contract": per,
        "note": "PROVISIONAL. Mirrors the spirit of evmbench_matcher_null_control. A low rate is "
        "necessary, not sufficient, to publish recall; the negatives null control and a larger "
        f"class-diverse corpus are still required. Read per_contract, not the aggregate, at "
        f"n={len(ev)}.",
    }


def _scope_findings(findings: list[dict], contract_file: str | None) -> list[dict]:
    """Keep only findings located in ``contract_file`` (a path relative to the crate root, as it
    appears in each finding's ``locations[].file``).

    Some independent negatives can only be reached as a WHOLE Cairo project: a single component
    file does not compile on its own, but the project's ``cairo_project.toml`` lets caracal compile
    it in-process (with source locations). Scanning the project yields findings across every
    contract in it, so when a negative names one ``contract_file`` we attribute only the findings
    that land in that file to it — the message string can reference several contracts, so the
    authoritative scope is the ``locations`` file, matched exactly. Without a ``contract_file`` the
    findings are returned unchanged (single-file targets already scope themselves)."""
    if not contract_file:
        return findings
    scoped = []
    for f in findings:
        if any((loc.get("file") == contract_file) for loc in (f.get("locations") or [])):
            scoped.append(f)
    return scoped


def scan_negatives(caracal: str, negatives: list[dict], slug_class: dict[str, str]) -> list[dict]:
    """Scan the ``negatives`` (contracts asserted to have NO vulnerability in any class).

    Kept entirely OUT of the positive scoring path: negatives have no ``class``, so they never
    enter the label loop, recall, per-class recall or the wrong-label trials. Each row records the
    classes Caracal spuriously credited (``detected_classes``) and the ``surface`` the label
    asserts the contract exercises (which classes its code could in principle trip).

    A negative may name a ``contract_file`` (relative to a fetched Cairo project): findings are then
    scoped to that file, so a project-level scan credits only the labelled contract."""
    rows = []
    scan_cache: dict[str, tuple[set, str, list]] = {}  # target -> detect() result
    for neg in negatives:
        target, ferr = resolve_target(neg)
        if target is None:
            rows.append({**neg, "status": "no_source", "detected_classes": [], "source_note": ferr})
            continue
        cf = neg.get("contract_file")
        if cf and not (target / cf).exists():
            # A misspelt or moved contract_file would otherwise scope to ZERO findings and be
            # recorded as a clean (silent) negative — a false clean. Fail loudly instead.
            rows.append(
                {
                    **neg,
                    "status": "no_source",
                    "detected_classes": [],
                    "source_note": f"contract_file not found under target: {cf}",
                }
            )
            continue
        # Overlay negatives share ONE target (the checkout root): compile the whole graph once.
        key = str(target)
        if key not in scan_cache:
            scan_cache[key] = detect(caracal, target)
        _slugs, status, findings = scan_cache[key]
        if status == "no_compile":
            rows.append({**neg, "status": "no_compile", "detected_classes": []})
            continue
        unscoped = findings
        findings = _scope_findings(findings, neg.get("contract_file"))
        slugs = {f.get("detector") for f in findings if f.get("detector")}
        detected = sorted({slug_class[s] for s in slugs if s in slug_class})
        row = {
            **neg,
            "status": "scanned",
            "detected_detectors": sorted(s for s in slugs if s),
            "detected_classes": detected,
            "detected_findings": findings,
        }
        if neg.get("contract_file"):
            # Advisor requirement: a scoped-silent result could hide a sink in ANOTHER file. Record,
            # for every slug mapped to a class this negative claims clean, WHERE it fired
            # project-wide, so silence at contract_file is never read without that context.
            claimed_slugs = {s for s, c in slug_class.items() if c in (neg.get("clean_for") or [])}
            sites: dict[str, list[str]] = {}
            for f in unscoped:
                det = f.get("detector")
                if det in claimed_slugs:
                    files = sorted({loc.get("file") for loc in (f.get("locations") or []) if loc.get("file")})
                    sites.setdefault(det, [])
                    for fl in files:
                        if fl not in sites[det]:
                            sites[det].append(fl)
            row["claimed_slug_sites_projectwide"] = {k: sorted(v) for k, v in sites.items()}
        rows.append(row)
    return rows


def _per_class_control(rows: list[dict], all_classes: list[str]) -> dict:
    """Per-class {controlled_by, false_positives} over a set of scanned negative rows.

    A class is CONTROLLED by a negative only where the negative both exercises the class
    (``surface``) AND is asserted clean for it (``clean_for``). A false positive is a class the
    negative is asserted clean for yet Caracal still credits. A class Caracal credits that the
    negative never claimed clean for is NOT a false positive (it is reported as
    ``credited_outside_claim`` at the summary level), because the clean claim never covered it."""
    out = {}
    for cls in all_classes:
        cb = [
            r["id"]
            for r in rows
            if cls in (r.get("surface") or []) and cls in (r.get("clean_for") or [])
        ]
        fp = [
            r["id"]
            for r in rows
            if cls in (r.get("clean_for") or []) and cls in (r.get("detected_classes") or [])
        ]
        if cb or fp:
            out[cls] = {"controlled_by": cb, "false_positives": fp}
    return out


def _credited_outside_claim(rows: list[dict]) -> list[dict]:
    """Negatives that credit a class they never asserted clean for (not counted as false positives,
    but recorded so the result is not read as silence)."""
    out = []
    for r in rows:
        extra = sorted(
            c for c in (r.get("detected_classes") or []) if c not in (r.get("clean_for") or [])
        )
        if extra:
            out.append({"id": r["id"], "classes": extra})
    return out


def negatives_null_control(
    neg_rows: list[dict], all_classes: list[str], mapped_classes: list[str]
) -> dict:
    """Specificity side of the benchmark: a clean contract should credit NO vulnerability class,
    so any class a negative is asserted clean for yet Caracal still credits is a FALSE POSITIVE.

    THREE kinds of negative are reported SEPARATELY and never pooled:
    ``referenced`` (independent third-party contracts with no bug — the only kind that counts
    toward the gate's INDEPENDENCE requirement), ``constructed_fixed`` (our fixed counterparts of
    the smoke contracts, written AFTER seeing which slugs fire — a specificity probe, counts only),
    and ``constructed_clean`` (fresh clean contracts we wrote to exercise a class on the safe side
    of its detector — a specificity probe, counts only, NOT independent).

    A class is CONTROLLED by a kind only where one of its negatives both exercises the class
    (``surface``) and is asserted clean for it (``clean_for``); a false positive is a
    class-claimed-clean that Caracal still credits. A credit on a class the negative never claimed
    clean for is reported under ``credited_outside_claim``, NOT a false positive.

    ``mapped_classes`` are the classes that have at least one Caracal detector (derived from the
    live taxonomy); only these can ever be controlled. Classes with NO mapped detector (e.g.
    ``business_logic``) are reported under ``classes_without_detector`` and are excluded from the
    gate by construction — the gate asks for every MAPPED-detector class to be controlled by an
    INDEPENDENT clean negative at a low false-positive rate. Constructed kinds probe specificity but
    do not satisfy independence, so they never open the gate on their own."""
    ev = [r for r in neg_rows if r["status"] == "scanned"]

    def _uncontrolled(rows: list[dict]) -> list[str]:
        controlled = {
            c for r in rows for c in (r.get("surface") or []) if c in (r.get("clean_for") or [])
        }
        return [c for c in mapped_classes if c not in controlled]

    def _kind_block(kind: str) -> dict:
        rows = [r for r in ev if r.get("kind") == kind]
        return {
            "contracts": [r["id"] for r in rows],
            "false_positive_contracts": sorted(
                r["id"]
                for r in rows
                if set(r.get("clean_for") or []) & set(r.get("detected_classes") or [])
            ),
            "per_class": _per_class_control(rows, mapped_classes),
            "credited_outside_claim": _credited_outside_claim(rows),
            "uncontrolled_mapped_classes": _uncontrolled(rows),
        }

    independent = [r for r in ev if r.get("kind") == "referenced-clean"]
    # Overlay-built referenced negatives (OZ components compiled via a synthesized host) are still
    # independent (component + host are both upstream, unmodified), but reached through extra
    # machinery. Report the gate BOTH ways so the pre-existing strict picture stays visible: without
    # them (the single-file cairo_level_tests negatives only) and with them.
    independent_strict = [r for r in independent if not r.get("overlay_built")]
    return {
        "compiled": len(ev),
        "no_compile": sum(r["status"] == "no_compile" for r in neg_rows),
        "no_source": sum(r["status"] == "no_source" for r in neg_rows),
        "classes_with_mapped_detector": list(mapped_classes),
        "classes_without_detector": [c for c in all_classes if c not in mapped_classes],
        "referenced": _kind_block("referenced-clean"),
        "constructed_fixed": _kind_block("constructed-fixed"),
        "constructed_clean": _kind_block("constructed-clean"),
        # Gate view: a mapped class is gate-controlled only by an INDEPENDENT (referenced) negative.
        # STRICT excludes the overlay-built OZ-component negatives; the inclusive view adds them.
        "uncontrolled_mapped_by_independent_strict": _uncontrolled(independent_strict),
        "uncontrolled_mapped_by_independent": _uncontrolled(independent),
        "note": "SEED null control, INSUFFICIENT to publish recall. Three kinds (referenced, "
        "constructed_fixed, constructed_clean) are reported separately and never pooled; only "
        "`referenced` is independent and counts toward the gate. A class is controlled only where a "
        "negative exercises it AND is asserted clean for it; a false positive is a class-claimed-"
        "clean still credited; a credit on a class never claimed clean is `credited_outside_claim`. "
        "Classes in `classes_without_detector` (no mapped detector, e.g. business_logic) are outside "
        "the gate by construction. The gate opens only when every class in "
        "`classes_with_mapped_detector` is controlled by an independent clean negative at a low "
        "false-positive rate; see `uncontrolled_mapped_by_independent`.",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", help="write full JSON result here")
    ap.add_argument(
        "--neg-out",
        help="also scan the labels file's `negatives` and write the null-control result here "
        "(kept separate from --out; the positive result is never altered)",
    )
    ap.add_argument(
        "--caracal",
        default=os.environ.get("CARACAL_BIN")
        or shutil.which("caracal")
        or str(Path.home() / ".cargo" / "bin" / "caracal"),
        help="path to the caracal binary (pinned fork)",
    )
    args = ap.parse_args()

    if not Path(args.caracal).exists():
        print(
            f"caracal binary not found at {args.caracal}; install the pinned fork or pass "
            f"--caracal / CARACAL_BIN",
            file=sys.stderr,
        )
        return 2

    meta = json.loads(LABELS.read_text())
    slug_class = owasp_to_class()
    rows = []
    for lab in meta["labels"]:
        cairo, ferr = resolve_target(lab)
        if cairo is None:
            rows.append({**lab, "status": "no_source", "detected_classes": [], "source_note": ferr})
            continue
        slugs, status, findings = detect(args.caracal, cairo)
        if status == "no_compile":
            rows.append({**lab, "status": "no_compile", "detected_classes": []})
            continue
        detected = sorted({slug_class[s] for s in slugs if s in slug_class})
        rows.append(
            {
                **lab,
                "status": "hit" if lab["class"] in detected else "miss",
                "detected_detectors": sorted(s for s in slugs if s),
                "detected_classes": detected,
                # Raw findings preserved so match scope stays auditable (each curated file is
                # a single contract module, so these are all the labelled target's findings).
                "detected_findings": findings,
            }
        )

    by_tier = {}
    for tier in sorted({r["tier"] for r in rows}):
        tier_rows = [r for r in rows if r["tier"] == tier]
        if tier in INDEPENDENT_TIERS:
            by_tier[tier] = {
                "overall": recall_summary(tier_rows),
                "per_class": per_class_recall(tier_rows),
            }
        else:
            note = COUNTS_TIER_NOTE.get(tier, f"{tier} tier; detection counts only")
            by_tier[tier] = {"counts": counts_summary(tier_rows, note)}

    independent = [r for r in rows if r["tier"] in INDEPENDENT_TIERS and r["status"] != "no_source"]
    all_classes = meta.get("classes", sorted({r["class"] for r in rows}))
    if independent:
        indep_recall = recall_summary(independent)
        # The number is real data, but it is NOT a published headline yet: the plan requires a
        # negatives null control first, and the current native-2x set is independent (third-party,
        # unmodified) but CONSTRUCTED CTF challenges, not real-world onchain exploits.
        indep_recall["provisional"] = True
        indep_recall["gate"] = (
            "PROVISIONAL — do NOT quote as the headline recall. The negatives null control the plan "
            "requires exists only as an INSUFFICIENT SEED (most classes uncontrolled; see "
            "negatives_null_control), and native-2x here are independent but CONSTRUCTED CTF "
            "challenges (third-party, unmodified), not real-world onchain exploits."
        )
    else:
        indep_recall = {"note": "no native-2x/onchain contracts yet; see porting roadmap"}
    result = {
        "corpus": meta["corpus"],
        "version": meta["version"],
        "analyzer": meta["analyzer"],
        "independent_recall": indep_recall,
        # Wrong-label control over every compiled contract (smoke + ported here); PROVISIONAL.
        # NOT the negatives null control the plan's gate needs — a SEED of that now exists (see
        # --neg-out / negatives_null_control) but is insufficient: most scored classes uncontrolled.
        "wrong_label_control": wrong_label_control(rows, all_classes),
        "by_tier": by_tier,
        "rows": rows,
    }
    wlc = result["wrong_label_control"]
    print(
        json.dumps(
            {
                "independent_recall": result["independent_recall"],
                "wrong_label_control": {
                    "control_type": wlc["control_type"],
                    "evaluable": wlc["evaluable"],
                    "spurious_hit_rate": wlc["spurious_hit_rate"],
                    "note": wlc["note"],
                },
                "by_tier": {t: next(iter(v.values())) for t, v in by_tier.items()},
            },
            indent=1,
        )
    )
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=1) + "\n")
        print(f"\nwrote {args.out}", file=sys.stderr)

    # Negatives null control — computed and written entirely separately from the positive result
    # so the canonical positive result file is never perturbed by it. Gated behind --neg-out so a
    # plain positive run never scans the negatives (keeps the commit-order discipline intact).
    negatives = meta.get("negatives", [])
    if negatives and args.neg_out:
        mapped_classes = sorted(set(slug_class.values()))
        neg_rows = scan_negatives(args.caracal, negatives, slug_class)
        nnc = negatives_null_control(neg_rows, all_classes, mapped_classes)
        print(
            "\n"
            + json.dumps(
                {
                    "negatives_null_control": {
                        "compiled": nnc["compiled"],
                        "no_compile": nnc["no_compile"],
                        "false_positives_per_kind": {
                            "referenced": nnc["referenced"]["false_positive_contracts"],
                            "constructed_fixed": nnc["constructed_fixed"][
                                "false_positive_contracts"
                            ],
                            "constructed_clean": nnc["constructed_clean"][
                                "false_positive_contracts"
                            ],
                        },
                        "classes_without_detector": nnc["classes_without_detector"],
                        "uncontrolled_mapped_by_independent_strict": nnc[
                            "uncontrolled_mapped_by_independent_strict"
                        ],
                        "uncontrolled_mapped_by_independent": nnc[
                            "uncontrolled_mapped_by_independent"
                        ],
                    }
                },
                indent=1,
            )
        )
        neg_result = {
            "corpus": meta["corpus"],
            "version": meta["version"],
            "analyzer": meta["analyzer"],
            "negatives_null_control": nnc,
            "rows": neg_rows,
        }
        Path(args.neg_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.neg_out).write_text(json.dumps(neg_result, indent=1) + "\n")
        print(f"wrote {args.neg_out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
