"""Bitcoin block headers: the Bitcoin part of `verify --offline` (roadmap item 15).

An anchor's proof ends in a block's Merkle root. With the block's 80-byte header stored next to it, three
checks need no network: the header carries that Merkle root; its hash meets the target it declares
(proof-of-work); and that target is Bitcoin's real one at the claimed height (keyanchor/difficulty.py).
Forging an anchor then means mining a real block at full difficulty.

A header does not contain its height, so offline the height is the proof's claim. Two limits follow and
are enforced here and in verify.py: heights before keyanchor existed (cheap old difficulty) are never
accepted offline, and an order between several key events is only decided online."""
from __future__ import annotations

import hashlib
from typing import Tuple

from .difficulty import BITS, FIRST_PERIOD

PERIOD = 2016  # blocks between difficulty adjustments
EARLIEST = FIRST_PERIOD * PERIOD
HEADER_SIZE = 80


def block_hash(header: bytes) -> bytes:
    """sha256d of the header, in Bitcoin's internal byte order (reverse for the usual hex form)."""
    return hashlib.sha256(hashlib.sha256(header).digest()).digest()


def target(bits: int) -> int:
    """The 256-bit target a compact nBits value encodes; ValueError for negative or overflowing values."""
    exponent, mantissa = bits >> 24, bits & 0x007FFFFF
    if bits & 0x00800000 or mantissa == 0 or exponent > 32:
        raise ValueError(f"invalid difficulty bits {bits:#010x}")
    return mantissa << (8 * (exponent - 3)) if exponent >= 3 else mantissa >> (8 * (3 - exponent))


def merkle_root(header: bytes) -> bytes:
    return header[36:68]


def time_of(header: bytes) -> int:
    return int.from_bytes(header[68:72], "little")


def check(header: bytes, height: int, root: bytes) -> Tuple[bool, str]:
    """(True, note) when the header proves `root` at `height` by proof-of-work alone; else (False, why).
    The note is empty, or says the height is newer than the difficulty table."""
    if len(header) != HEADER_SIZE:
        return False, f"stored header of block {height} is not {HEADER_SIZE} bytes"
    if merkle_root(header) != root:
        return False, f"stored header of block {height} belongs to another block"
    if height < EARLIEST:
        return False, f"block {height} is older than keyanchor (block {EARLIEST:,}): check it online"
    bits = int.from_bytes(header[72:76], "little")
    try:
        declared = target(bits)
    except ValueError as exc:
        return False, f"block {height}: {exc}"
    index = height // PERIOD - FIRST_PERIOD
    note = ""
    if index < len(BITS):
        if bits != BITS[index]:
            return False, f"block {height}: difficulty is not Bitcoin's at that height"
    elif declared > 4 * target(BITS[-1]):  # Bitcoin's difficulty never fell 4x; newer releases extend the table
        return False, f"block {height}: difficulty far below Bitcoin's; check it online"
    else:
        note = "newer than keyanchor's difficulty table"
    if int.from_bytes(block_hash(header), "little") > declared:
        return False, f"block {height}: stored header has no valid proof-of-work"
    return True, note
