"""Address → scriptPubKey decoding (Base58Check, BIP-173 bech32, BIP-350 bech32m)."""

from __future__ import annotations

import hashlib

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3


def _b58decode_check(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    payload, check = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != check:
        raise ValueError("bad Base58Check checksum")
    return payload


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _convertbits(data, frombits, tobits):
    acc, bits, out, maxv = 0, 0, [], (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("invalid padding")
    return bytes(out)


def _segwit_decode(addr: str):
    addr_l = addr.lower()
    hrp, _, data = addr_l.rpartition("1")
    values = [BECH32.index(c) for c in data]
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    const = _polymod(hrp_exp + values)
    version = values[0]
    if (version == 0 and const != 1) or (version > 0 and const != BECH32M_CONST):
        raise ValueError("bad bech32/bech32m checksum")
    prog = _convertbits(values[1:-6], 5, 8)
    if not (2 <= len(prog) <= 40) or (version == 0 and len(prog) not in (20, 32)):
        raise ValueError("invalid witness program length")
    return version, prog


def script_pubkey(address: str) -> bytes:
    """scriptPubKey for a mainnet or testnet Bitcoin address."""
    if address.lower().startswith(("bc1", "tb1", "bcrt1")):
        version, prog = _segwit_decode(address)
        op = 0x00 if version == 0 else 0x50 + version
        return bytes([op, len(prog)]) + prog
    payload = _b58decode_check(address)
    prefix, h = payload[0], payload[1:]
    if prefix in (0x00, 0x6F):
        return b"\x76\xa9\x14" + h + b"\x88\xac"
    if prefix in (0x05, 0xC4):
        return b"\xa9\x14" + h + b"\x87"
    raise ValueError(f"unknown address prefix 0x{prefix:02x}")
