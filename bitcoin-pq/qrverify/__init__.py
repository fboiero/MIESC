"""QR-Verify: independent verification tooling for Bitcoin's post-quantum proposals.

Currently: an executable validator for BIP-360 (Pay-to-Merkle-Root) spends, written from the
specification text and independent of the BIP's Python reference implementation (which only
constructs outputs and control blocks).
"""

__all__ = ["p2mr", "bip340", "tx"]
