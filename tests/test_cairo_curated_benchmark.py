"""Tests for the Cairo-curated benchmark scorer (labels, taxonomy, wrong-label control).

These exercise the pure scoring functions on SYNTHETIC inputs — they do not invoke caracal,
so they run without the pinned fork. The wrong-label control and the out-of-taxonomy
(business_logic) behaviour are checked here because the real corpus is too small (n=2 ported,
same class) to exercise them meaningfully; see docs/plans/2026-12-10_CAIRO_CURATED_M1_PLAN.md.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "benchmarks"))

import cairo_curated_eval as ev  # noqa: E402

LABELS = json.loads(ev.LABELS.read_text())
ALL_CLASSES = LABELS["classes"]
MAPPED_CLASSES = sorted(set(ev.owasp_to_class().values()))


# --- labels / provenance consistency -------------------------------------------------------


def test_labels_file_is_valid_and_classes_known():
    ids = [lab["id"] for lab in LABELS["labels"]]
    assert ids == sorted(set(ids)), "label ids must be unique"
    for lab in LABELS["labels"]:
        assert lab["class"] in ALL_CLASSES, f"{lab['id']} has unknown class {lab['class']}"
        assert lab["tier"] in LABELS["tiers"], f"{lab['id']} has unknown tier {lab['tier']}"
        # A label is either VENDORED (file under its tier dir) or BY REFERENCE (fetch block).
        if "file" in lab:
            assert lab["file"].startswith(lab["tier"] + "/"), f"{lab['id']} file not under tier"
            assert "fetch" not in lab, f"{lab['id']} must not be both vendored and referenced"
        else:
            assert "fetch" in lab, f"{lab['id']} has neither 'file' nor 'fetch'"


def test_ported_labels_carry_full_provenance():
    ported = [lab for lab in LABELS["labels"] if lab["tier"] == "ported"]
    assert ported, "expected at least one ported label"
    for lab in ported:
        p = lab["provenance"]
        assert re.fullmatch(r"[0-9a-f]{40}", p["commit"]), f"{lab['id']} commit not a full SHA"
        assert p["original_repo"].startswith("https://")
        assert p["original_path"].endswith(".cairo")
        assert "license" in p and p["license"]
        assert "port_notes" in p and p["port_notes"]


def test_label_files_when_present_are_non_empty():
    # Green before porting (ported files absent) and after (present + non-trivial).
    for lab in LABELS["labels"]:
        if "file" not in lab:
            continue  # referenced (fetch) labels are never vendored locally
        f = ev.DATASET / lab["file"]
        if f.exists():
            assert f.stat().st_size > 0, f"{lab['id']} points to an empty file"


# --- referenced (native-2x by fetch) labels ------------------------------------------------


def test_referenced_labels_carry_a_valid_fetch_block():
    referenced = [lab for lab in LABELS["labels"] if "fetch" in lab]
    assert referenced, "expected at least one referenced (native-2x) label"
    for lab in referenced:
        assert "file" not in lab, f"{lab['id']} referenced label must not vendor a file"
        fx = lab["fetch"]
        assert fx["repo"].startswith("https://"), f"{lab['id']} fetch repo not https"
        assert re.fullmatch(r"[0-9a-f]{40}", fx["commit"]), f"{lab['id']} fetch commit not a SHA"
        assert fx["path"].endswith(".cairo"), f"{lab['id']} fetch path not a .cairo file"
        assert fx.get("license"), f"{lab['id']} fetch block must state a license posture"


def test_resolve_target_handles_vendored_missing_and_malformed():
    # Vendored + present -> (path, None). Use CC-001's real smoke file.
    vendored = next(lab for lab in LABELS["labels"] if lab.get("file"))
    path, err = ev.resolve_target(vendored)
    assert err is None and path is not None and path.exists()
    # Vendored + missing -> (None, note), never an exception.
    path, err = ev.resolve_target({"file": "smoke/vulnerable/does_not_exist.cairo"})
    assert path is None and "missing" in err
    # Neither file nor fetch -> (None, note).
    path, err = ev.resolve_target({"id": "Z"})
    assert path is None and "neither" in err


def test_native_2x_is_an_independent_tier():
    assert "native-2x" in ev.INDEPENDENT_TIERS and "onchain" in ev.INDEPENDENT_TIERS
    assert "smoke" not in ev.INDEPENDENT_TIERS and "ported" not in ev.INDEPENDENT_TIERS


# --- taxonomy: business_logic must map to NO detector (expected-MISS class) -----------------


def test_owasp_to_class_never_yields_business_logic():
    mapped = set(ev.owasp_to_class().values())
    assert "business_logic" not in mapped, "business_logic must not be reachable from any detector"
    assert mapped, "taxonomy produced no mappings at all"


def test_business_logic_row_stays_a_miss_in_the_denominator():
    # A label whose class no detector can emit must count as an evaluable MISS, never drop/crash.
    rows = [
        {
            "id": "X",
            "class": "business_logic",
            "tier": "ported",
            "status": "miss",
            "detected_classes": ["reentrancy"],
        },
    ]
    summ = ev.recall_summary(rows)
    assert summ["evaluable"] == 1
    assert summ["hits"] == 0
    assert summ["recall"] == 0.0
    pc = ev.per_class_recall(rows)
    assert pc["business_logic"]["evaluable"] == 1 and pc["business_logic"]["recall"] == 0.0


# --- wrong-label control -------------------------------------------------------------------


def test_wrong_label_control_counts_spurious_hits():
    # Contract A: detectors emitted reentrancy; its true class is business_logic.
    #   wrong classes that appear in detected_classes -> spurious credit (reentrancy).
    # Contract B: no detected classes -> no spurious credit for any wrong label.
    rows = [
        {
            "id": "A",
            "class": "business_logic",
            "status": "miss",
            "detected_classes": ["reentrancy"],
        },
        {"id": "B", "class": "access_control", "status": "miss", "detected_classes": []},
    ]
    nc = ev.wrong_label_control(rows, ALL_CLASSES)
    assert nc["evaluable"] == 2
    # trials = (len(classes)-1) per contract
    assert nc["wrong_label_trials"] == 2 * (len(ALL_CLASSES) - 1)
    # exactly one spurious credit: reentrancy on contract A (B credits nothing)
    assert nc["spurious_hits"] == 1
    a = next(p for p in nc["per_contract"] if p["id"] == "A")
    assert a["spurious_classes"] == ["reentrancy"]


def test_wrong_label_control_ignores_non_evaluable_rows():
    rows = [
        {"id": "C", "class": "business_logic", "status": "no_compile", "detected_classes": []},
        {"id": "D", "class": "business_logic", "status": "no_source", "detected_classes": []},
    ]
    nc = ev.wrong_label_control(rows, ALL_CLASSES)
    assert nc["evaluable"] == 0
    assert nc["spurious_hit_rate"] is None


# --- counts summary (smoke + ported report counts, never a recall rate) --------------------


# --- negatives null control (specificity side) --------------------------------------------


def test_negatives_are_valid_and_separate_from_positive_labels():
    negs = LABELS.get("negatives", [])
    assert negs, "expected a negatives null-control seed"
    positive_ids = {lab["id"] for lab in LABELS["labels"]}
    for neg in negs:
        assert neg["id"] not in positive_ids, f"{neg['id']} is both a label and a negative"
        assert neg["kind"] in (
            "referenced-clean",
            "constructed-fixed",
            "constructed-clean",
        ), neg["id"]
        assert ("file" in neg) ^ ("fetch" in neg), f"{neg['id']} needs exactly one of file/fetch"
        assert "class" not in neg, f"{neg['id']} negatives must carry no positive class"
        for cls in neg.get("surface", []):
            assert cls in ALL_CLASSES, f"{neg['id']} surface has unknown class {cls}"


def test_negatives_null_control_uses_clean_for_not_surface():
    rows = [
        # referenced-clean claimed clean for access_control, still credited -> false positive
        {
            "id": "N1",
            "kind": "referenced-clean",
            "surface": ["access_control"],
            "clean_for": ["access_control"],
            "status": "scanned",
            "detected_classes": ["access_control"],
        },
        # referenced-clean exercising nothing, credits nothing
        {
            "id": "N2",
            "kind": "referenced-clean",
            "surface": [],
            "clean_for": [],
            "status": "scanned",
            "detected_classes": [],
        },
        # constructed-fixed claimed clean ONLY for l1_l2_messaging (silenced), still credits
        # arithmetic -> NOT a false positive (arithmetic was never claimed clean), reported as
        # credited_outside_claim
        {
            "id": "N3",
            "kind": "constructed-fixed",
            "surface": ["l1_l2_messaging", "arithmetic"],
            "clean_for": ["l1_l2_messaging"],
            "status": "scanned",
            "detected_classes": ["arithmetic"],
        },
        # constructed-fixed claimed clean for access_control, still credited -> false positive
        {
            "id": "N5",
            "kind": "constructed-fixed",
            "surface": ["access_control"],
            "clean_for": ["access_control"],
            "status": "scanned",
            "detected_classes": ["access_control"],
        },
        # constructed-clean claimed clean for reentrancy and genuinely silent -> clean, controls it
        {
            "id": "N6",
            "kind": "constructed-clean",
            "surface": ["reentrancy"],
            "clean_for": ["reentrancy"],
            "status": "scanned",
            "detected_classes": [],
        },
        # a non-compiling negative is excluded from the compiled denominator
        {"id": "N4", "kind": "referenced-clean", "surface": [], "status": "no_compile"},
    ]
    nnc = ev.negatives_null_control(rows, ALL_CLASSES, MAPPED_CLASSES)
    assert nnc["compiled"] == 5 and nnc["no_compile"] == 1
    # false positives are per kind, never pooled (three kinds)
    assert nnc["referenced"]["false_positive_contracts"] == ["N1"]
    assert nnc["constructed_fixed"]["false_positive_contracts"] == ["N5"]
    assert nnc["constructed_clean"]["false_positive_contracts"] == []
    # N3's arithmetic credit is OUTSIDE its claim, not a false positive
    assert nnc["constructed_fixed"]["credited_outside_claim"] == [
        {"id": "N3", "classes": ["arithmetic"]}
    ]
    # l1_l2_messaging is controlled by N3 and shows NO false positive (the fix silenced it)
    l1 = nnc["constructed_fixed"]["per_class"]["l1_l2_messaging"]
    assert l1["controlled_by"] == ["N3"] and l1["false_positives"] == []
    # the constructed-clean reentrancy negative controls reentrancy with no false positive
    re = nnc["constructed_clean"]["per_class"]["reentrancy"]
    assert re["controlled_by"] == ["N6"] and re["false_positives"] == []
    # business_logic has no mapped detector -> reported separately, never "uncontrolled"
    assert "business_logic" in nnc["classes_without_detector"]
    assert "business_logic" not in nnc["uncontrolled_mapped_by_independent"]
    # reentrancy is controlled by a constructed (not independent) negative, so the GATE view
    # (independent only) still lists it as uncontrolled
    assert "reentrancy" in nnc["uncontrolled_mapped_by_independent"]
    assert "reentrancy" not in nnc["constructed_clean"]["uncontrolled_mapped_classes"]


def test_counts_summary_tallies_without_recall():
    rows = [
        {"status": "hit"},
        {"status": "miss"},
        {"status": "miss"},
        {"status": "no_compile"},
    ]
    c = ev.counts_summary(rows, "note")
    assert c == {
        "labeled": 4,
        "class_detected": 1,
        "class_missed": 2,
        "no_compile": 1,
        "note": "note",
    }
    assert "recall" not in c and "wilson95" not in c


# --- project-scoped findings + degraded-fallback guard -------------------------------------


class _Proc:
    def __init__(self, returncode, stdout, stderr):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def test_scope_findings_filters_by_location_file():
    findings = [
        {"detector": "a", "locations": [{"file": "contracts/token_bridge.cairo", "line": 1}]},
        {"detector": "b", "locations": [{"file": "contracts/test_contract.cairo", "line": 2}]},
        {"detector": "c", "locations": [{"file": "components/upgradable.cairo", "line": 3}]},
    ]
    scoped = ev._scope_findings(findings, "contracts/token_bridge.cairo")
    assert [f["detector"] for f in scoped] == ["a"]
    # a finding spanning several files is kept if ANY location is in the scoped file
    multi = [
        {
            "detector": "d",
            "locations": [{"file": "x.cairo"}, {"file": "contracts/token_bridge.cairo"}],
        }
    ]
    assert ev._scope_findings(multi, "contracts/token_bridge.cairo") == multi
    # no contract_file -> unchanged (single-file targets already scope themselves)
    assert ev._scope_findings(findings, None) == findings


def test_detect_treats_prebuilt_artifact_fallback_as_not_evaluable(monkeypatch):
    # caracal exits 0 but could not compile in-process, so it analyzed pre-built artifacts: this
    # degraded run must be recorded not-evaluable, never as a clean (silent) negative.
    note = (
        "NOTE: cannot compile this Scarb project in-process: build-external-contracts ...\n"
        "NOTE: analyzing pre-built artifacts instead - source locations are unavailable\n"
    )
    monkeypatch.setattr(ev.subprocess, "run", lambda *a, **k: _Proc(0, "[]", note))
    slugs, status, findings = ev.detect("caracal", Path("proj"))
    assert status == "no_compile" and slugs == set() and findings == []


def test_detect_parses_json_after_a_stdout_preamble(monkeypatch):
    stdout = (
        "Compiling with Cairo. Found cairo_project.toml.\n"
        '[{"detector": "reentrancy", "locations": []}]'
    )
    monkeypatch.setattr(ev.subprocess, "run", lambda *a, **k: _Proc(0, stdout, ""))
    slugs, status, findings = ev.detect("caracal", Path("proj"))
    assert status == "ok" and slugs == {"reentrancy"} and len(findings) == 1


def _crate_with_token_bridge(tmp_path):
    cf = tmp_path / "contracts" / "token_bridge.cairo"
    cf.parent.mkdir(parents=True)
    cf.write_text("// present\n")
    return tmp_path


def test_scan_negatives_scopes_findings_to_contract_file(monkeypatch, tmp_path):
    # A project scan sees findings in several files; only the labelled contract_file is credited.
    crate = _crate_with_token_bridge(tmp_path)
    all_findings = [
        {
            "detector": "unchecked-l1-handler-from",
            "locations": [{"file": "contracts/other_bridge.cairo", "line": 9}],
        },
        {
            "detector": "reentrancy",
            "locations": [{"file": "contracts/token_bridge.cairo", "line": 1}],
        },
    ]
    monkeypatch.setattr(ev, "resolve_target", lambda neg: (crate, None))
    monkeypatch.setattr(
        ev, "detect", lambda c, p: ({f["detector"] for f in all_findings}, "ok", all_findings)
    )
    neg = {
        "id": "NEG-X",
        "kind": "referenced-clean",
        "surface": ["reentrancy"],
        "clean_for": ["reentrancy"],
        "contract_file": "contracts/token_bridge.cairo",
    }
    slug_class = {"reentrancy": "reentrancy", "unchecked-l1-handler-from": "l1_l2_messaging"}
    rows = ev.scan_negatives("caracal", [neg], slug_class)
    # the other file's l1_l2 finding is excluded; only token_bridge's reentrancy is credited
    assert rows[0]["detected_classes"] == ["reentrancy"]
    assert rows[0]["detected_detectors"] == ["reentrancy"]
    assert len(rows[0]["detected_findings"]) == 1


def test_scan_negatives_missing_contract_file_is_no_source_not_clean(monkeypatch, tmp_path):
    # A misspelt/moved contract_file must NOT be scored as a silent clean negative: a scan that
    # scopes to zero findings would look clean. It is reported no_source and detect() is not run.
    monkeypatch.setattr(ev, "resolve_target", lambda neg: (tmp_path, None))

    def _boom(*a, **k):  # detect must not be reached
        raise AssertionError("detect() should not run when contract_file is absent")

    monkeypatch.setattr(ev, "detect", _boom)
    neg = {
        "id": "NEG-Y",
        "kind": "referenced-clean",
        "surface": ["l1_l2_messaging"],
        "clean_for": ["l1_l2_messaging"],
        "contract_file": "contracts/does_not_exist.cairo",
    }
    rows = ev.scan_negatives("caracal", [neg], {})
    assert rows[0]["status"] == "no_source"
    assert rows[0]["detected_classes"] == [] and "does_not_exist" in rows[0]["source_note"]


# --- OZ overlay (synthesizing a compilable caracal target from a fetched OZ checkout) -----------


def _fake_oz_checkout(tmp_path):
    """A minimal stand-in for a fetched OZ v0.20.0 checkout: the crate-root dirs the overlay
    references plus the four test mocks it copies into the host crate. Contents are irrelevant to
    the pure overlay builder — only the paths must exist."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "Scarb.toml").write_text("[package]\nname = 'openzeppelin'\n")  # upstream manifest
    for rel in ev.OZ_OVERLAY_CRATES.values():
        (tmp_path / rel).mkdir(parents=True, exist_ok=True)
        (tmp_path / rel / "lib.cairo").write_text("// crate root\n")
    mocks = tmp_path / "packages" / "test_common" / "src" / "mocks"
    mocks.mkdir(parents=True, exist_ok=True)
    for m in ev.OZ_OVERLAY_MOCKS:
        (mocks / f"{m}.cairo").write_text(f"// mock {m}\n#[starknet::contract]\npub mod {m} {{}}\n")
    return tmp_path


def test_render_oz_manifest_has_relative_roots_and_overrides():
    crates = {"openzeppelin_governance": "packages/governance/src", "_oz_host": "_oz_host/src"}
    man = ev._render_oz_manifest(crates)
    # crate roots are RELATIVE (no leading / and no ../ — ../ roots drop locations[].file)
    assert 'openzeppelin_governance = "packages/governance/src"' in man
    assert "../" not in man
    # each crate gets an override with the experimental features the OZ graph needs to compile
    assert "[config.override.openzeppelin_governance]" in man
    assert "negative_impls = true" in man
    # and a dependency edge to the other crate (every crate may import every other)
    assert "[config.override.openzeppelin_governance.dependencies._oz_host]" in man


def test_build_oz_overlay_is_additive_and_returns_root(tmp_path):
    dest = _fake_oz_checkout(tmp_path)
    scarb_before = (dest / "Scarb.toml").read_text()
    up_mock_before = (dest / "packages/test_common/src/mocks/votes.cairo").read_text()

    target, err = ev._build_oz_overlay(dest)
    assert err is None and target == dest

    # ADDED: a root manifest and a host crate listing every mock as a module
    assert (dest / "cairo_project.toml").exists()
    host_lib = (dest / "_oz_host" / "src" / "lib.cairo").read_text()
    for m in ev.OZ_OVERLAY_MOCKS:
        assert f"pub mod {m};" in host_lib
        assert (dest / "_oz_host" / "src" / f"{m}.cairo").exists()
    # NON-DESTRUCTIVE: upstream files are untouched (mocks copied OUT of the checkout, not into it)
    assert (dest / "Scarb.toml").read_text() == scarb_before
    assert (dest / "packages/test_common/src/mocks/votes.cairo").read_text() == up_mock_before
    # idempotent: a second build over its own output still succeeds
    target2, err2 = ev._build_oz_overlay(dest)
    assert err2 is None and target2 == dest


def test_build_oz_overlay_fails_loudly_on_missing_mock(tmp_path):
    dest = _fake_oz_checkout(tmp_path)
    (dest / "packages/test_common/src/mocks/governor.cairo").unlink()
    target, err = ev._build_oz_overlay(dest)
    assert target is None and "governor" in err


def test_build_oz_overlay_refuses_to_clobber_upstream_cairo_project(tmp_path):
    dest = _fake_oz_checkout(tmp_path)
    (dest / "cairo_project.toml").write_text(
        "[crate_roots]\nsomething = 'x'\n"
    )  # unexpected upstream
    target, err = ev._build_oz_overlay(dest)
    assert target is None and "overwrite" in err


def test_scope_findings_handles_packages_path_format():
    # locations[].file as caracal renders them for the overlay: <crate_root>/<within-crate path>.
    findings = [
        {
            "detector": "block-values-for-randomness",
            "locations": [{"file": "packages/governance/src/votes/votes.cairo", "line": 1}],
        },
        {
            "detector": "unused-return",
            "locations": [{"file": "packages/governance/src/multisig/multisig.cairo", "line": 2}],
        },
    ]
    scoped = ev._scope_findings(findings, "packages/governance/src/votes/votes.cairo")
    assert [f["detector"] for f in scoped] == ["block-values-for-randomness"]
    # a sibling crate file with the same basename does NOT collide (exact-path match)
    assert ev._scope_findings(findings, "packages/governance/src/token/votes.cairo") == []


def test_scan_negatives_overlay_compiles_once_and_records_projectwide(monkeypatch, tmp_path):
    # Two overlay negatives share ONE target (the checkout root): detect() must run exactly once,
    # and each row must record where its CLAIMED slugs fired project-wide (not just at its file).
    root = tmp_path
    (root / "packages/governance/src/votes").mkdir(parents=True)
    (root / "packages/governance/src/votes/votes.cairo").write_text("// v\n")
    (root / "packages/governance/src/multisig").mkdir(parents=True)
    (root / "packages/governance/src/multisig/multisig.cairo").write_text("// m\n")
    all_findings = [
        {
            "detector": "block-values-for-randomness",
            "locations": [{"file": "packages/governance/src/multisig/multisig.cairo", "line": 9}],
        },
    ]
    calls = {"n": 0}

    def _detect(_c, _p):
        calls["n"] += 1
        return ({f["detector"] for f in all_findings}, "ok", all_findings)

    monkeypatch.setattr(ev, "resolve_target", lambda neg: (root, None))
    monkeypatch.setattr(ev, "detect", _detect)
    negs = [
        {
            "id": "NEG-A",
            "kind": "referenced-clean",
            "overlay_built": True,
            "surface": ["bad_randomness"],
            "clean_for": ["bad_randomness"],
            "contract_file": "packages/governance/src/votes/votes.cairo",
        },
        {
            "id": "NEG-B",
            "kind": "referenced-clean",
            "overlay_built": True,
            "surface": ["bad_randomness"],
            "clean_for": ["bad_randomness"],
            "contract_file": "packages/governance/src/multisig/multisig.cairo",
        },
    ]
    slug_class = {"block-values-for-randomness": "bad_randomness"}
    rows = ev.scan_negatives("caracal", negs, slug_class)
    assert calls["n"] == 1  # one compile for both overlay negatives
    by_id = {r["id"]: r for r in rows}
    # NEG-A (votes) is SILENT at its own file, but the project-wide record shows the slug fired in
    # multisig — so the scoped-clean result is never read as whole-project silence.
    assert by_id["NEG-A"]["detected_classes"] == []
    assert by_id["NEG-A"]["claimed_slug_sites_projectwide"] == {
        "block-values-for-randomness": ["packages/governance/src/multisig/multisig.cairo"]
    }
    # NEG-B (multisig) legitimately credits the class at its own file (a false positive there)
    assert by_id["NEG-B"]["detected_classes"] == ["bad_randomness"]


def test_resolve_target_overlay_branch_builds_overlay(monkeypatch, tmp_path):
    # A fetch with overlay=="oz" must, after the SHA check, synthesize the overlay and return the
    # checkout ROOT (not dest/path). Network is mocked: a pre-written .fetched marker skips the
    # clone, and rev-parse is stubbed to the pinned commit.
    commit = "7756fd1de2b4ebd239fa6e372d75535cea02e5e5"
    cache = tmp_path / "cache"
    dest = cache / commit[:16]
    _fake_oz_checkout(dest)
    (dest / ".fetched").write_text(commit + "\n")
    monkeypatch.setattr(ev, "FETCH_CACHE", cache)

    class _P:
        def __init__(self, out):
            self.stdout, self.returncode, self.stderr = out, 0, ""

    monkeypatch.setattr(ev.subprocess, "run", lambda *a, **k: _P(commit + "\n"))
    neg = {
        "id": "NEG-OZ",
        "fetch": {
            "repo": "https://github.com/OpenZeppelin/cairo-contracts",
            "commit": commit,
            "path": ".",
            "overlay": "oz",
        },
    }
    target, err = ev.resolve_target(neg)
    assert err is None and target == dest
    assert (dest / "cairo_project.toml").exists()
    assert (dest / "_oz_host" / "src" / "security.cairo").exists()


def test_negatives_null_control_reports_gate_with_and_without_overlay():
    rows = [
        {
            "id": "NEG-S",
            "status": "scanned",
            "kind": "referenced-clean",
            "surface": ["arithmetic"],
            "clean_for": ["arithmetic"],
            "detected_classes": [],
        },
        {
            "id": "NEG-O",
            "status": "scanned",
            "kind": "referenced-clean",
            "overlay_built": True,
            "surface": ["bad_randomness"],
            "clean_for": ["bad_randomness"],
            "detected_classes": [],
        },
    ]
    mapped = ["arithmetic", "bad_randomness", "reentrancy"]
    out = ev.negatives_null_control(rows, mapped, mapped)
    # STRICT view (single-file negatives only): overlay's bad_randomness is NOT yet controlled
    assert set(out["uncontrolled_mapped_by_independent_strict"]) == {"bad_randomness", "reentrancy"}
    # INCLUSIVE view (adds overlay): bad_randomness becomes controlled, reentrancy stays the limit
    assert set(out["uncontrolled_mapped_by_independent"]) == {"reentrancy"}
