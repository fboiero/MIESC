"""Minimal Bitcoin transaction parsing and serialization (BIP-141 witness format)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import List, Tuple


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def ser_bytes(b: bytes) -> bytes:
    return compact_size(len(b)) + b


class Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("truncated transaction")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "little")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "little")

    def varint(self) -> int:
        b = self.take(1)[0]
        if b < 0xFD:
            return b
        return int.from_bytes(self.take({0xFD: 2, 0xFE: 4, 0xFF: 8}[b]), "little")

    def varbytes(self) -> bytes:
        return self.take(self.varint())


@dataclass
class TxIn:
    prevout: bytes  # 36 bytes: txid (internal order) || vout (LE)
    script_sig: bytes
    sequence: int
    witness: List[bytes] = field(default_factory=list)


@dataclass
class TxOut:
    amount: int
    script_pubkey: bytes

    def serialize(self) -> bytes:
        return self.amount.to_bytes(8, "little") + ser_bytes(self.script_pubkey)


@dataclass
class Tx:
    version: int
    vin: List[TxIn]
    vout: List[TxOut]
    locktime: int

    @classmethod
    def parse(cls, raw: bytes) -> "Tx":
        r = Reader(raw)
        version = r.u32()
        segwit = r.data[r.pos : r.pos + 2] == b"\x00\x01"
        if segwit:
            r.take(2)
        vin = [TxIn(r.take(36), r.varbytes(), r.u32()) for _ in range(r.varint())]
        vout = [TxOut(r.u64(), r.varbytes()) for _ in range(r.varint())]
        if segwit:
            for txin in vin:
                txin.witness = [r.varbytes() for _ in range(r.varint())]
        locktime = r.u32()
        if r.pos != len(raw):
            raise ValueError("trailing bytes after transaction")
        return cls(version, vin, vout, locktime)


Prevout = Tuple[int, bytes]  # (amount in sats, scriptPubKey)
