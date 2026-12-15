#!/usr/bin/env python3
"""BIP-360 conformance run: the independent validator against the official vectors and the
reference implementation.

Checks, each reported separately:
  1. spending vectors   every valid input of every fully signed vector transaction validates,
                        and every intermediate value (leaf hash, Merkle root, control block,
                        signature message, sighash) matches the vector;
  2. invalid spends     every invalid-spend vector is rejected with the vector's error;
  3. construction       for every construction vector, the validator's Merkle root recomputed
                        from each expected control block equals the expected root;
  4. differential       random script trees: the reference implementation builds the root and
                        each control block, the validator recomputes the root from each control
                        block; any disagreement is a finding;
  5. mutation           every single-bit flip of the witness of a valid vector input must be
                        rejected, except flips inside an annex or the initial stack of an
                        input whose script does not depend on them;
  6. boundaries         control blocks of 1 + 32*m bytes for m = 0..128 pass the size check,
                        m = 129 and non-multiple lengths fail.

Usage:
    python -m qrverify.conformance            # from bitcoin-pq/
    python -m qrverify.conformance --out results.json --seed 1 --trees 500
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import random
import sys
from pathlib import Path

from . import p2mr
from .tx import Tx

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "third_party" / "bip-0360"


def _load_ref():
    spec = importlib.util.spec_from_file_location("p2mr_ref", VECTORS / "p2mr_ref.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _h(b: bytes) -> str:
    return b.hex()


def check_spending(spending: dict) -> dict:
    ok, fails, checked = 0, [], 0
    for group in spending["scriptPathSpending"]:
        tx = Tx.parse(bytes.fromhex(group["auxiliary"]["fullySignedTx"]))
        prevouts = [
            (u["amountSats"], bytes.fromhex(u["scriptPubKey"]))
            for u in group["given"]["utxosSpent"]
        ]
        for inp in group["inputSpending"]:
            idx = inp["given"]["txinIndex"]
            inter = inp["intermediary"]
            try:
                info = p2mr.validate_input(tx, idx, prevouts)
            except Exception as e:  # noqa: BLE001 - every failure is a finding
                fails.append({"input": idx, "error": f"{type(e).__name__}: {e}"})
                continue
            mism = []
            if _h(info.leaf_hash) != inter["leafHash"]:
                mism.append("leafHash")
            if _h(info.merkle_root) != inter["merkleRoot"]:
                mism.append("merkleRoot")
            if _h(info.control) != inter["controlBlock"]:
                mism.append("controlBlock")
            if inter.get("sigMsg") is not None:
                ht = inp["given"]["hashType"]
                msg = p2mr.signature_message(tx, idx, prevouts, ht, info.leaf_hash, info.annex)
                if _h(msg) != inter["sigMsg"]:
                    mism.append("sigMsg")
                if _h(p2mr.tagged_hash("TapSighash", msg)) != inter["sigHash"]:
                    mism.append("sigHash")
            if list(tx.vin[idx].witness) != [bytes.fromhex(w) for w in inp["expected"]["witness"]]:
                mism.append("witness")
            checked += 1
            if mism:
                fails.append({"input": idx, "mismatch": mism})
            else:
                ok += 1
    return {
        "inputs": checked + sum(1 for f in fails if "error" in f),
        "passed": ok,
        "failures": fails,
    }


def check_invalid(spending: dict) -> dict:
    ok, fails = 0, []
    for v in spending["invalidSpending"]:
        tx = Tx.parse(bytes.fromhex(v["given"]["rawTx"]))
        u = v["given"]["utxoSpent"]
        prevouts = [(u["amountSats"], bytes.fromhex(u["scriptPubKey"]))]
        want = v["expected"]["error"]
        try:
            p2mr.validate_input(tx, 0, prevouts)
            fails.append({"id": v["id"], "got": "accepted", "want": want})
        except p2mr.ValidationError as e:
            if str(e) == want:
                ok += 1
            else:
                fails.append({"id": v["id"], "got": str(e), "want": want})
    return {"vectors": len(spending["invalidSpending"]), "passed": ok, "failures": fails}


def _leaves(tree):
    if isinstance(tree, dict):
        return [tree]
    out = []
    for t in tree:
        out.extend(_leaves(t))
    return out


def check_construction(construction: dict) -> dict:
    ok, fails, n = 0, [], 0
    for v in construction["test_vectors"]:
        exp = v["expected"]
        if "scriptPathControlBlocks" not in exp:
            continue
        root = bytes.fromhex(exp["scriptPubKey"])[2:]
        for leaf, cb in zip(
            _leaves(v["given"]["scriptTree"]), exp["scriptPathControlBlocks"], strict=True
        ):
            n += 1
            got = p2mr.root_from_control_block(bytes.fromhex(leaf["script"]), bytes.fromhex(cb))
            if got == root:
                ok += 1
            else:
                fails.append({"id": v["id"], "leaf": leaf.get("id")})
    return {"leaves": n, "passed": ok, "failures": fails}


def _random_tree(rng: random.Random, depth: int, max_depth: int, allow_empty: bool):
    if depth >= max_depth or (depth > 0 and rng.random() < 0.35):
        size = (
            rng.choice([0, 1, 2, 34, 75, 76, 255, 256, 520])
            if allow_empty
            else rng.choice([1, 2, 34, 75, 76, 255, 256, 520])
        )
        version = rng.choice([0xC0, 0xC0, 0xC0, 0xC2, 0xFA, 0x50 & 0xFE, 0xFE])
        return {"script": rng.randbytes(size).hex(), "leafVersion": version}
    return [
        _random_tree(rng, depth + 1, max_depth, allow_empty),
        _random_tree(rng, depth + 1, max_depth, allow_empty),
    ]


def check_differential(ref, seed: int, trees: int) -> dict:
    rng = random.Random(seed)
    leaves, ok, fails, ref_rejects = 0, 0, [], []
    for t in range(trees):
        tree = _random_tree(rng, 0, rng.choice([1, 2, 4, 8, 16]), allow_empty=True)
        if isinstance(tree, dict):
            tree = [tree, _random_tree(rng, 1, 1, True)]
        try:
            root = ref.compute_merkle_root(tree)
            paths = ref.walk_script_tree_paths(tree)
            blocks = [ref.compute_control_block(p, tree) for p in paths]
        except ValueError as e:
            ref_rejects.append({"tree": t, "reason": str(e)})
            continue
        for leaf, cb in zip(_leaves(tree), blocks, strict=True):
            leaves += 1
            got = p2mr.root_from_control_block(bytes.fromhex(leaf["script"]), cb)
            if got == root:
                ok += 1
            else:
                fails.append({"tree": t, "leaf_version": leaf["leafVersion"]})
    reasons = sorted({r["reason"] for r in ref_rejects})
    return {
        "trees": trees,
        "leaves": leaves,
        "agree": ok,
        "disagree": fails,
        "reference_refused_trees": len(ref_rejects),
        "reference_refusal_reasons": reasons,
    }


def check_mutations(spending: dict) -> dict:
    """Flip every bit of every witness element of every valid vector input."""
    total, rejected, accepted_expected, unexpected = 0, 0, 0, []
    for group in spending["scriptPathSpending"]:
        raw = bytes.fromhex(group["auxiliary"]["fullySignedTx"])
        prevouts = [
            (u["amountSats"], bytes.fromhex(u["scriptPubKey"]))
            for u in group["given"]["utxosSpent"]
        ]
        base = Tx.parse(raw)
        for idx, txin in enumerate(base.vin):
            if not p2mr.is_p2mr(prevouts[idx][1]):
                continue
            info = p2mr.validate_input(base, idx, prevouts)
            n_tail = 3 if info.annex is not None else 2
            signed = info.leaf_version == p2mr.TAPSCRIPT_LEAF_VERSION and len(txin.witness) > n_tail
            for e, elem in enumerate(txin.witness):
                is_annex = info.annex is not None and e == len(txin.witness) - 1
                is_stack = e < len(txin.witness) - n_tail
                for bit in range(len(elem) * 8):
                    total += 1
                    mutated = bytearray(elem)
                    mutated[bit // 8] ^= 1 << (bit % 8)
                    tx = Tx.parse(raw)
                    tx.vin[idx].witness[e] = bytes(mutated)
                    try:
                        p2mr.validate_input(tx, idx, prevouts)
                        if (is_annex and not signed) or (is_stack and not signed):
                            accepted_expected += 1
                        else:
                            unexpected.append({"input": idx, "element": e, "bit": bit})
                    except (p2mr.ValidationError, p2mr.Unsupported):
                        rejected += 1
    return {
        "mutations": total,
        "rejected": rejected,
        "accepted_as_consensus_allows": accepted_expected,
        "accepted_unexpectedly": unexpected,
    }


def check_boundaries() -> dict:
    script = b"\x51"
    fails = []
    for m in range(0, 130):
        cb = bytes([0xC1]) + b"\x00" * (32 * m)
        try:
            p2mr.check_commitment(b"\x00" * 32, [script, cb])
        except p2mr.ValidationError as e:
            size_ok = str(e) != "invalid control block size"
            if size_ok != (m <= 128):
                fails.append({"m": m, "error": str(e)})
    for extra in (1, 31, 33):
        try:
            p2mr.check_commitment(b"\x00" * 32, [script, bytes([0xC1]) + b"\x00" * extra])
            fails.append({"length": 1 + extra, "error": "accepted"})
        except p2mr.ValidationError as e:
            if str(e) != "invalid control block size":
                fails.append({"length": 1 + extra, "error": str(e)})
    return {"cases": 130 + 3, "failures": fails}


def run(seed: int = 1, trees: int = 300) -> dict:
    spending = json.loads((VECTORS / "p2mr_spending.json").read_text())
    construction = json.loads((VECTORS / "p2mr_construction.json").read_text())
    ref = _load_ref()
    return {
        "bip360_commit": "c1adae92e056679a24d0849d46a9909e5f3cbf93",
        "spending_vectors": check_spending(spending),
        "invalid_spend_vectors": check_invalid(spending),
        "construction_vectors": check_construction(construction),
        "differential_vs_reference": check_differential(ref, seed, trees),
        "witness_bit_flip_mutations": check_mutations(spending),
        "control_block_boundaries": check_boundaries(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--trees", type=int, default=300)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    r = run(a.seed, a.trees)
    s, i, c, d, m, b = (r[k] for k in list(r)[1:])
    print(
        f"spending vectors     {s['passed']}/{s['inputs']} inputs valid with matching intermediates"
    )
    print(f"invalid spends       {i['passed']}/{i['vectors']} rejected with the vector's error")
    print(
        f"construction         {c['passed']}/{c['leaves']} control blocks commit to the expected root"
    )
    print(
        f"differential         {d['agree']}/{d['leaves']} leaves agree over {d['trees']} random trees; "
        f"reference refused {d['reference_refused_trees']} trees: {d['reference_refusal_reasons']}"
    )
    print(
        f"mutations            {m['rejected']}/{m['mutations']} rejected, {m['accepted_as_consensus_allows']} "
        f"accepted where consensus allows, {len(m['accepted_unexpectedly'])} unexpected"
    )
    print(f"boundaries           {b['cases'] - len(b['failures'])}/{b['cases']}")
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(r, indent=2) + "\n")
    bad = (
        s["failures"]
        or i["failures"]
        or c["failures"]
        or d["disagree"]
        or m["accepted_unexpectedly"]
        or b["failures"]
    )
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
