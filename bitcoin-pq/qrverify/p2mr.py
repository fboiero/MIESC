"""Executable specification of BIP-360 (Pay-to-Merkle-Root) spend validation.

Written from the "Script Validation" section of BIP-360 v0.13.0 and from BIP-341/342 for the
signature message, independently of the BIP's Python reference implementation. It validates
the P2MR commitment layer completely (witness shape, annex, control block, Merkle root) and
executes a tapscript subset: data pushes, OP_0..OP_16, OP_CHECKSIG with 32-byte BIP-340 keys,
OP_RETURN, OP_SUCCESSx and future leaf versions. Any other opcode raises Unsupported rather
than guessing, so a "valid" verdict is never produced for code it does not model.

Error strings match the ``expected.error`` values of the BIP-360 spending test vectors.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence

from . import bip340
from .tx import Prevout, Tx, compact_size, ser_bytes, sha256

TAPSCRIPT_LEAF_VERSION = 0xC0
ANNEX_TAG = 0x50
MAX_PATH_NODES = 128

SIGHASH_DEFAULT, SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE = 0x00, 0x01, 0x02, 0x03
SIGHASH_ANYONECANPAY = 0x80
VALID_HASH_TYPES = {0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83}

OP_0, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4 = 0x00, 0x4C, 0x4D, 0x4E
OP_1NEGATE, OP_1, OP_16 = 0x4F, 0x51, 0x60
OP_RETURN, OP_CHECKSIG = 0x6A, 0xAC
# BIP-342 OP_SUCCESSx opcodes.
OP_SUCCESS = (
    {80, 98, 126, 127, 128, 129, 131, 132, 133, 134, 137, 138, 141, 142}
    | set(range(149, 154))
    | set(range(187, 255))
)


class ValidationError(Exception):
    """The spend is invalid under BIP-360; ``str(e)`` is the vector-style error name."""


class Unsupported(Exception):
    """The leaf script uses an opcode outside the modelled tapscript subset."""


def tagged_hash(tag: str, data: bytes) -> bytes:
    return bip340.tagged_hash(tag, data)


def tapleaf_hash(script: bytes, leaf_version: int) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + ser_bytes(script))


def tapbranch_hash(a: bytes, b: bytes) -> bytes:
    return tagged_hash("TapBranch", a + b if a < b else b + a)


def root_from_control_block(script: bytes, control: bytes) -> bytes:
    """Merkle root committed by ``script`` and ``control`` (BIP-360 steps k0..km)."""
    k = tapleaf_hash(script, control[0] & 0xFE)
    for j in range((len(control) - 1) // 32):
        k = tapbranch_hash(k, control[1 + 32 * j : 33 + 32 * j])
    return k


def is_p2mr(script_pubkey: bytes) -> bool:
    return len(script_pubkey) == 34 and script_pubkey[0] == 0x52 and script_pubkey[1] == 0x20


# ---------------------------------------------------------------------------------------------
# Signature message (BIP-341 SigMsg with ext_flag = 1 and the BIP-342 extension)
# ---------------------------------------------------------------------------------------------


def signature_message(
    tx: Tx,
    index: int,
    prevouts: Sequence[Prevout],
    hash_type: int,
    leaf_hash: bytes,
    annex: Optional[bytes],
) -> bytes:
    """Return epoch || SigMsg || ext, whose TapSighash is the BIP-340 message."""
    if hash_type not in VALID_HASH_TYPES:
        raise ValidationError("invalid hash type")
    out_type = SIGHASH_ALL if hash_type == SIGHASH_DEFAULT else hash_type & 0x03
    acp = bool(hash_type & SIGHASH_ANYONECANPAY)
    m = bytes([0x00, hash_type])
    m += tx.version.to_bytes(4, "little") + tx.locktime.to_bytes(4, "little")
    if not acp:
        m += sha256(b"".join(i.prevout for i in tx.vin))
        m += sha256(b"".join(a.to_bytes(8, "little") for a, _ in prevouts))
        m += sha256(b"".join(ser_bytes(s) for _, s in prevouts))
        m += sha256(b"".join(i.sequence.to_bytes(4, "little") for i in tx.vin))
    if out_type not in (SIGHASH_NONE, SIGHASH_SINGLE):
        m += sha256(b"".join(o.serialize() for o in tx.vout))
    m += bytes([2 + (1 if annex is not None else 0)])  # ext_flag = 1 → spend_type = 2 | annex
    if acp:
        txin = tx.vin[index]
        amount, spk = prevouts[index]
        m += txin.prevout + amount.to_bytes(8, "little") + ser_bytes(spk)
        m += txin.sequence.to_bytes(4, "little")
    else:
        m += index.to_bytes(4, "little")
    if annex is not None:
        m += sha256(ser_bytes(annex))
    if out_type == SIGHASH_SINGLE:
        if index >= len(tx.vout):
            raise ValidationError("SIGHASH_SINGLE without matching output")
        m += sha256(tx.vout[index].serialize())
    return m + leaf_hash + b"\x00" + b"\xff\xff\xff\xff"


# ---------------------------------------------------------------------------------------------
# Tapscript subset
# ---------------------------------------------------------------------------------------------


def _parse_script(script: bytes) -> List[tuple]:
    ops, i = [], 0
    while i < len(script):
        op = script[i]
        i += 1
        if 0x01 <= op <= 0x4B:
            n = op
        elif op == OP_PUSHDATA1:
            n, i = script[i], i + 1
        elif op == OP_PUSHDATA2:
            n, i = int.from_bytes(script[i : i + 2], "little"), i + 2
        elif op == OP_PUSHDATA4:
            n, i = int.from_bytes(script[i : i + 4], "little"), i + 4
        else:
            ops.append((op, None))
            continue
        if i + n > len(script):
            raise ValidationError("script push past end")
        ops.append((op, script[i : i + n]))
        i += n
    return ops


def _cast_to_bool(v: bytes) -> bool:
    for i, b in enumerate(v):
        if b != 0:
            return not (i == len(v) - 1 and b == 0x80)
    return False


def execute_tapscript(script: bytes, stack: List[bytes], sighash) -> None:
    """Run ``script`` on ``stack``; raise ValidationError on failure. ``sighash(ht)`` → msg."""
    # BIP-342: any OP_SUCCESSx anywhere (scanning past pushes) makes the script succeed.
    i = 0
    while i < len(script):
        op = script[i]
        if op in OP_SUCCESS:
            return
        i += 1
        if 0x01 <= op <= 0x4B:
            i += op
        elif op == OP_PUSHDATA1 and i < len(script):
            i += 1 + script[i]
        elif op == OP_PUSHDATA2:
            i += 2 + int.from_bytes(script[i : i + 2], "little")
        elif op == OP_PUSHDATA4:
            i += 4 + int.from_bytes(script[i : i + 4], "little")
    stack = list(stack)
    for op, data in _parse_script(script):
        if data is not None:
            stack.append(data)
        elif op == OP_0:
            stack.append(b"")
        elif op == OP_1NEGATE:
            stack.append(b"\x81")
        elif OP_1 <= op <= OP_16:
            stack.append(bytes([op - OP_1 + 1]))
        elif op == OP_RETURN:
            raise ValidationError("OP_RETURN executed")
        elif op == OP_CHECKSIG:
            if len(stack) < 2:
                raise ValidationError("missing signature")
            pubkey, sig = stack.pop(), stack.pop()
            if len(pubkey) == 0:
                raise ValidationError("empty public key")
            if len(sig) == 0:
                stack.append(b"")
                continue
            if len(pubkey) != 32:  # unknown public key type: succeeds for non-empty sig
                stack.append(b"\x01")
                continue
            if len(sig) == 64:
                hash_type = SIGHASH_DEFAULT
            elif len(sig) == 65:
                hash_type = sig[64]
                if hash_type == SIGHASH_DEFAULT:
                    raise ValidationError("invalid hash type")
            else:
                raise ValidationError("invalid signature size")
            msg = tagged_hash("TapSighash", sighash(hash_type))
            if not bip340.verify(msg, pubkey, sig[:64]):
                raise ValidationError("invalid signature")
            stack.append(b"\x01")
        else:
            raise Unsupported(f"opcode 0x{op:02x} is outside the modelled tapscript subset")
    if len(stack) != 1:
        raise ValidationError("stack not clean")
    if not _cast_to_bool(stack[0]):
        raise ValidationError("script evaluated to false")


# ---------------------------------------------------------------------------------------------
# P2MR input validation (BIP-360 "Script Validation")
# ---------------------------------------------------------------------------------------------


@dataclass
class SpendInfo:
    leaf_version: int
    script: bytes
    control: bytes
    annex: Optional[bytes]
    leaf_hash: bytes
    merkle_root: bytes


def check_commitment(witness_program: bytes, witness: Sequence[bytes]) -> SpendInfo:
    """BIP-360 checks up to and including the Merkle-root comparison."""
    stack = list(witness)
    if len(stack) == 0:
        raise ValidationError("empty witness")
    if len(stack) < 2:
        raise ValidationError("fewer than two witness elements")
    annex = None
    if len(stack[-1]) > 0 and stack[-1][0] == ANNEX_TAG:
        if len(stack) == 2:
            raise ValidationError("annex with fewer than two remaining witness elements")
        annex = stack.pop()
    control, script = stack[-1], stack[-2]
    if (
        len(control) < 1
        or (len(control) - 1) % 32 != 0
        or (len(control) - 1) // 32 > MAX_PATH_NODES
    ):
        raise ValidationError("invalid control block size")
    if control[0] & 0x01 != 0x01:
        raise ValidationError("invalid control byte")
    root = root_from_control_block(script, control)
    if root != witness_program:
        raise ValidationError("witness program mismatch")
    return SpendInfo(
        control[0] & 0xFE, script, control, annex, tapleaf_hash(script, control[0] & 0xFE), root
    )


def validate_input(tx: Tx, index: int, prevouts: Sequence[Prevout]) -> SpendInfo:
    """Validate input ``index`` of ``tx`` spending a P2MR output. Raises on failure."""
    _, spk = prevouts[index]
    if not is_p2mr(spk):
        raise ValueError("input does not spend a P2MR output")
    witness = tx.vin[index].witness
    info = check_commitment(spk[2:], witness)
    if info.leaf_version != TAPSCRIPT_LEAF_VERSION:
        return info  # future leaf versions succeed unconditionally (BIP-342)
    n_tail = 3 if info.annex is not None else 2
    initial_stack = list(witness[: len(witness) - n_tail])
    execute_tapscript(
        info.script,
        initial_stack,
        lambda ht: signature_message(tx, index, prevouts, ht, info.leaf_hash, info.annex),
    )
    return info


__all__ = [
    "ValidationError",
    "Unsupported",
    "validate_input",
    "check_commitment",
    "signature_message",
    "root_from_control_block",
    "tapleaf_hash",
    "tapbranch_hash",
    "compact_size",
]
