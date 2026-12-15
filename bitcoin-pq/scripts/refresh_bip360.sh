#!/usr/bin/env bash
# Re-vendor BIP-360 vectors and the Python reference implementation at a bitcoin/bips commit.
# Usage: scripts/refresh_bip360.sh <commit>
set -euo pipefail
COMMIT="${1:?usage: $0 <bitcoin/bips commit>}"
TMP="$(mktemp -d)"
git -C "$TMP" init -q
git -C "$TMP" remote add origin https://github.com/bitcoin/bips
git -C "$TMP" sparse-checkout set bip-0360
git -C "$TMP" fetch -q --depth 1 --filter=blob:none origin "$COMMIT"
git -C "$TMP" checkout -q FETCH_HEAD
DEST="$(cd "$(dirname "$0")/.." && pwd)/third_party/bip-0360"
cp "$TMP"/bip-0360/ref-impl/common/tests/data/*.json "$DEST"/
cp "$TMP"/bip-0360/ref-impl/python/p2mr.py "$DEST"/p2mr_ref.py
echo "Vendored bip-0360 at $COMMIT into $DEST; update README.md and conformance.py commit pins."
