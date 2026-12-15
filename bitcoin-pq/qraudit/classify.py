"""Quantum-exposure classification of Bitcoin outputs.

A coin is exposed "at rest" when the public key needed to spend it is already visible on-chain,
so a sufficiently capable quantum computer could derive the private key at leisure.

Classes:
  structural   exposed by design: P2PK, bare multisig, P2TR (key path)
  reuse        hash-locked type (P2PKH, P2WPKH, P2SH, P2WSH) whose key or script was already
               revealed by an earlier spend from the same scriptPubKey
  hidden       hash-locked and never spent from, or P2MR (BIP-360): not exposed at rest
  n/a          OP_RETURN and other unspendable outputs
  unknown      anything else
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Set

STRUCTURAL, REUSE, HIDDEN, NA, UNKNOWN = "structural", "reuse", "hidden", "n/a", "unknown"


def script_type(spk: bytes) -> str:
    n = len(spk)
    if n in (35, 67) and spk[0] == n - 2 and spk[-1] == 0xAC and spk[1] in (2, 3, 4):
        return "p2pk"
    if n == 25 and spk[:3] == b"\x76\xa9\x14" and spk[-2:] == b"\x88\xac":
        return "p2pkh"
    if n == 23 and spk[:2] == b"\xa9\x14" and spk[-1] == 0x87:
        return "p2sh"
    if n == 22 and spk[:2] == b"\x00\x14":
        return "p2wpkh"
    if n == 34 and spk[:2] == b"\x00\x20":
        return "p2wsh"
    if n == 34 and spk[:2] == b"\x51\x20":
        return "p2tr"
    if n == 34 and spk[:2] == b"\x52\x20":
        return "p2mr"
    if n >= 1 and spk[0] == 0x6A:
        return "op_return"
    if n >= 37 and spk[-1] == 0xAE and 0x51 <= spk[0] <= 0x60 and 0x51 <= spk[-2] <= 0x60:
        return "bare_multisig"
    return "unknown"


HASH_LOCKED = {"p2pkh", "p2sh", "p2wpkh", "p2wsh"}
STRUCTURAL_TYPES = {"p2pk", "bare_multisig", "p2tr"}


def exposure(spk: bytes, revealed: Optional[Set[bytes]] = None) -> str:
    t = script_type(spk)
    if t in STRUCTURAL_TYPES:
        return STRUCTURAL
    if t in HASH_LOCKED:
        return REUSE if revealed and spk in revealed else HIDDEN
    if t == "p2mr":
        return HIDDEN
    if t == "op_return":
        return NA
    return UNKNOWN


@dataclass
class Coin:
    outpoint: str
    value_sats: int
    script_pubkey: bytes
    label: str = ""

    @property
    def script_type(self) -> str:
        return script_type(self.script_pubkey)


@dataclass
class Assessment:
    coin: Coin
    exposure: str
    priority: int  # 1 = migrate first


_PRIORITY = {STRUCTURAL: 1, REUSE: 2, UNKNOWN: 3, HIDDEN: 4, NA: 5}


def assess(coins: Iterable[Coin], revealed: Optional[Set[bytes]] = None) -> List[Assessment]:
    """Classify coins and order them for migration: exposed first, larger values first."""
    out = [Assessment(c, exposure(c.script_pubkey, revealed), 0) for c in coins]
    out.sort(key=lambda a: (_PRIORITY[a.exposure], -a.coin.value_sats))
    for i, a in enumerate(out, 1):
        a.priority = i
    return out


def summary(assessments: List[Assessment]) -> dict:
    by = {}
    for a in assessments:
        row = by.setdefault(a.exposure, {"coins": 0, "value_sats": 0})
        row["coins"] += 1
        row["value_sats"] += a.coin.value_sats
    total = sum(a.coin.value_sats for a in assessments) or 1
    exposed = sum(a.coin.value_sats for a in assessments if a.exposure in (STRUCTURAL, REUSE))
    return {"by_exposure": by, "exposed_value_sats": exposed, "exposed_share": exposed / total}
