# BIP-360 reference material (vendored, pinned)

Copied unmodified from https://github.com/bitcoin/bips at commit
`c1adae92e056679a24d0849d46a9909e5f3cbf93` (BIP-360 version 0.13.0, 4 December 2026):

| File here | Upstream path |
|---|---|
| `p2mr_construction.json` | `bip-0360/ref-impl/common/tests/data/p2mr_construction.json` |
| `p2mr_pqc_construction.json` | `bip-0360/ref-impl/common/tests/data/p2mr_pqc_construction.json` |
| `p2mr_spending.json` | `bip-0360/ref-impl/common/tests/data/p2mr_spending.json` |
| `p2mr_ref.py` | `bip-0360/ref-impl/python/p2mr.py` |

BIP-360 and its reference material are licensed BSD-3-Clause by their authors
(Hunter Beast, Ethan Heilman, Isabel Foxen Duke and contributors). They are vendored so the
conformance tests are hermetic; `scripts/refresh_bip360.sh` re-fetches them at a given commit.
