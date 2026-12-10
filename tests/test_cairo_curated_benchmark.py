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
        assert neg["kind"] in ("referenced-clean", "constructed-fixed"), neg["id"]
        assert ("file" in neg) ^ ("fetch" in neg), f"{neg['id']} needs exactly one of file/fetch"
        assert "class" not in neg, f"{neg['id']} negatives must carry no positive class"
        for cls in neg.get("surface", []):
            assert cls in ALL_CLASSES, f"{neg['id']} surface has unknown class {cls}"


def test_negatives_null_control_splits_kinds_and_flags_false_positives():
    rows = [
        # referenced-clean that exercises access_control and spuriously credits it (false positive)
        {
            "id": "N1",
            "kind": "referenced-clean",
            "surface": ["access_control"],
            "status": "scanned",
            "detected_classes": ["access_control"],
        },
        # referenced-clean with no surface, credits nothing
        {
            "id": "N2",
            "kind": "referenced-clean",
            "surface": [],
            "status": "scanned",
            "detected_classes": [],
        },
        # constructed-fixed that still credits arithmetic (fix did not silence it)
        {
            "id": "N3",
            "kind": "constructed-fixed",
            "surface": ["l1_l2_messaging", "arithmetic"],
            "status": "scanned",
            "detected_classes": ["arithmetic"],
        },
        # a non-compiling negative is excluded from the compiled denominator
        {"id": "N4", "kind": "referenced-clean", "surface": [], "status": "no_compile"},
    ]
    nnc = ev.negatives_null_control(rows, ALL_CLASSES)
    assert nnc["compiled"] == 3 and nnc["no_compile"] == 1
    # kinds are reported separately, never pooled
    assert nnc["referenced"]["crediting_a_spurious_class"] == ["N1"]
    assert nnc["constructed_fixed"]["crediting_a_spurious_class"] == ["N3"]
    # access_control is controlled by N1 and shows the false positive
    ac = nnc["referenced"]["per_class"]["access_control"]
    assert ac["controlled_by"] == ["N1"] and ac["false_positives"] == ["N1"]
    # a class nothing exercises is reported uncontrolled
    assert "reentrancy" in nnc["uncontrolled_classes"]
    assert "access_control" not in nnc["uncontrolled_classes"]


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
