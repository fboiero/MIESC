"""Tests for the DeFiHackLabs victim-contract benchmark (builder, labels, scorer)."""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "benchmarks"))

import build_datasets as bd  # noqa: E402
import defihacklabs_victim_eval as ev  # noqa: E402

ADDR = "0x1F1Ca4e8236CD13032653391dB7e9544a6ad123E"


def _poc(tmp_path, body):
    d = tmp_path / "2024-01"
    d.mkdir()
    p = d / "Gamma_exp.sol"
    p.write_text(body)
    return p


def test_parse_poc_header_extracts_fields(tmp_path):
    p = _poc(
        tmp_path,
        f"// Lost : ~$6.3m\n// Vulnerable Contract : {ADDR}\n"
        'vm.createSelectFork("arbitrum", 166_873_291);\n',
    )
    row = bd.parse_poc_header(p)
    assert row["poc"] == "2024-01/Gamma_exp.sol"
    assert row["chain_id"] == 42161
    assert row["block"] == 166873291
    assert row["victim_address"] == ADDR


def test_parse_poc_header_returns_none_without_fork(tmp_path):
    assert bd.parse_poc_header(_poc(tmp_path, f"// Vulnerable Contract : {ADDR}\n")) is None


def test_parse_poc_header_accepts_explorer_url(tmp_path):
    p = _poc(
        tmp_path,
        f"// Vulnerable Contract : https://etherscan.io/address/{ADDR}\n"
        'vm.createSelectFork("mainnet", 1);\n',
    )
    assert bd.parse_poc_header(p)["victim_address"] == ADDR


def test_pinned_commit_is_full_sha():
    assert re.fullmatch(r"[0-9a-f]{40}", bd.DEFIHACKLABS_COMMIT)


def test_labels_file_is_consistent():
    meta = json.loads(bd.VICTIM_LABELS.read_text())
    labels = meta["labels"]
    assert len(labels) >= 50
    assert len({lab["id"] for lab in labels}) == len(labels)
    assert all(lab["class"] in meta["classes"] for lab in labels)
    assert all(lab["confidence"] in meta["confidence_levels"] for lab in labels)
    assert meta["defihacklabs_commit"] == bd.DEFIHACKLABS_COMMIT


def test_labels_resolve_in_candidates():
    cands = json.loads(bd.VICTIM_CANDIDATES.read_text())
    assert cands["defihacklabs_commit"] == bd.DEFIHACKLABS_COMMIT
    pocs = {c["poc"] for c in cands["candidates"]}
    for lab in json.loads(bd.VICTIM_LABELS.read_text())["labels"]:
        assert lab["poc"] in pocs, lab["poc"]


def test_per_class_recall_wilson():
    rows = [
        {"class": "reentrancy", "status": s} for s in ("hit", "hit", "hit", "miss", "no_source")
    ]
    st = ev.per_class_recall(rows)["reentrancy"]
    assert (st["labeled"], st["evaluable"], st["hits"], st["recall"]) == (5, 4, 3, 0.75)
    assert st["wilson95"] == list(ev.wilson_ci(3, 4))


def test_per_class_recall_all_no_source():
    st = ev.per_class_recall([{"class": "access_control", "status": "no_source"}])["access_control"]
    assert st["evaluable"] == 0 and st["recall"] is None


def test_is_hit():
    assert ev.is_hit("business_logic", {"reentrancy", "access_control"}) is False
    assert ev.is_hit("reentrancy", {"reentrancy"}) is True
