#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
"""Bag-of-cells header and cell-descriptor boundary contexts for the `codec` harness.

Every context decodes a small bag of cells as type `cell`, so only bag
decoding and re-serialization run. One field of the header or of one cell
descriptor is set to a boundary or an inconsistent value:

- counts: `absent_count` 1 with roots + absent within the cell count, and
  above it; zero cells; zero roots; more roots than cells;
- widths: reference size 0 and 5, offset size 0 and 9;
- total size declared one byte larger and one byte smaller than the cells;
- the index: correct, decreasing, correct with cache bits, cache bits without
  an index, index with CRC, and the two old magics (indexed, indexed with
  CRC);
- the two reserved header flag bits;
- descriptors: 5 and 7 references, a data length larger than the bytes, a
  missing completion tag, a level mask on an ordinary cell, an exotic cell of
  unknown type and a library cell of the wrong length;
- child levels: an ordinary cell below the root serialized with level mask 0
  over a level-1 pruned branch; an ordinary root with mask 1 over it (native
  refuses a root of nonzero level); and a Merkle proof with mask 0 and with
  mask 1 over the same branch (a proof shifts its child's mask down by one);
- order: a reference back to the root, cells stored in reverse order, a
  duplicated cell and a cell no root reaches.

The output feeds `runner/conformance.py create --harness codec --family
boc-header-boundaries --source authored`, so the effects are the native
reference's; the Rust codec must then match every row.

    boc_header_contexts.py <new contexts.jsonl>
"""

import base64
import json
import sys
from pathlib import Path

MAGIC = bytes.fromhex("b5ee9c72")
MAGIC_INDEXED = bytes.fromhex("68ff65f3")
MAGIC_INDEXED_CRC = bytes.fromhex("acc3a728")


def crc32c(data):
    """CRC-32C (Castagnoli), as the bag trailer stores it (little endian)."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return (crc ^ 0xFFFFFFFF).to_bytes(4, "little")


class Cell:
    def __init__(self, data, refs=(), d1=None, d2=None):
        self.data, self.refs = data, list(refs)
        self.d1 = len(self.refs) if d1 is None else d1
        self.d2 = 2 * len(data) if d2 is None else d2

    def raw(self, size):
        body = bytes([self.d1, self.d2]) + self.data
        return body + b"".join(r.to_bytes(size, "big") for r in self.refs)


def standard():
    """Root with two children: 2 data bytes and 1 byte plus a completion tag."""
    return [Cell(b"\xab\xcd", [1, 2]), Cell(b"\x01"), Cell(b"\x58", d2=1)]


def bag(
    cells,
    roots=(0,),
    size=1,
    off=None,
    absent=0,
    cell_count=None,
    root_count=None,
    total_delta=0,
    index=None,
    cache_bits=False,
    crc=False,
    flags=0,
    magic=MAGIC,
):
    # A zero reference size still needs some reference bytes to be wrong about.
    raws = [c.raw(max(size, 1)) for c in cells]
    body = b"".join(raws)
    total = len(body) + total_delta
    if off is None:
        off = max(1, (total.bit_length() + 7) // 8)
    width = max(size, 0)
    count = len(cells) if cell_count is None else cell_count
    rcount = len(roots) if root_count is None else root_count
    head = magic
    if magic == MAGIC:
        mode = (0x80 if index is not None else 0) | (0x40 if crc else 0)
        mode |= (0x20 if cache_bits else 0) | (flags << 3) | size
        head += bytes([mode])
    else:
        head += bytes([size])
    head += bytes([off])
    for value in (count, rcount, absent):
        head += value.to_bytes(width, "big") if width else b""
    head += total.to_bytes(off, "big") if off else b""
    if magic == MAGIC:
        head += b"".join(r.to_bytes(width, "big") for r in roots)
    if index is not None:
        head += b"".join(v.to_bytes(off, "big") for v in index)
    data = head + body
    if crc:
        data += crc32c(data)
    return base64.b64encode(data).decode()


PRUNED_HASH = b"\x5a" * 32
PRUNED_DEPTH = 7


def pruned():
    """A level-1 pruned branch: type 1, mask 1, one hash and one depth."""
    data = b"\x01\x01" + PRUNED_HASH + PRUNED_DEPTH.to_bytes(2, "big")
    return Cell(data, d1=0x28)


def merkle_proof_data():
    """Merkle proof body over `pruned()`: type 3, its level-0 hash and depth."""
    return b"\x03" + PRUNED_HASH + PRUNED_DEPTH.to_bytes(2, "big")


def offsets(cells, size, cache_bits=False):
    """Cumulative end offset of each cell; with cache bits, value * 2 + bit."""
    out, end = [], 0
    for cell in cells:
        end += len(cell.raw(size))
        out.append(end * 2 + 1 if cache_bits else end)
    return out


def contexts():
    s = standard()
    rows = {
        "canonical": bag(s),
        "absent-one-within-cells": bag(s, absent=1),
        "absent-over-cells": bag(s, absent=3),
        "zero-cells": bag([], roots=(), cell_count=0, root_count=0),
        "zero-roots": bag(s, roots=(), root_count=0),
        "roots-over-cells": bag(s, roots=(0, 0, 0, 0), root_count=4),
        "ref-size-zero": bag(s, size=0),
        "ref-size-five": bag(s, size=5),
        "offset-size-zero": bag(s, off=0),
        "offset-size-nine": bag(s, off=9),
        "total-size-plus-one": bag(s, total_delta=1),
        "total-size-minus-one": bag(s, total_delta=-1),
        "index-correct": bag(s, index=offsets(s, 1)),
        "index-decreasing": bag(s, index=list(reversed(offsets(s, 1)))),
        "index-with-cache-bits": bag(s, index=offsets(s, 1, True), cache_bits=True),
        "cache-bits-without-index": bag(s, cache_bits=True),
        "index-with-crc": bag(s, index=offsets(s, 1), crc=True),
        "old-magic-indexed": bag(s, index=offsets(s, 1), magic=MAGIC_INDEXED),
        "old-magic-indexed-crc": bag(
            s, index=offsets(s, 1), crc=True, magic=MAGIC_INDEXED_CRC
        ),
        "reserved-flag-low": bag(s, flags=1),
        "reserved-flag-high": bag(s, flags=2),
        "descriptor-five-refs": bag([Cell(b"\xab\xcd", [1, 2], d1=5), *s[1:]]),
        "descriptor-seven-refs": bag([Cell(b"\xab\xcd", [1, 2], d1=7), *s[1:]]),
        "descriptor-data-longer": bag([s[0], Cell(b"\x01", d2=4), s[2]]),
        "missing-completion-tag": bag([s[0], s[1], Cell(b"\x00", d2=1)]),
        "level-mask-on-ordinary": bag([s[0], Cell(b"\x01", d1=0x20), s[2]]),
        "exotic-unknown-type": bag([s[0], Cell(b"\x09" + b"\x00" * 33, d1=0x08), s[2]]),
        "library-wrong-length": bag(
            [s[0], Cell(b"\x02" + b"\x00" * 31, d1=0x08), s[2]]
        ),
        "reference-back-to-root": bag([s[0], Cell(b"\x01", [0]), s[2]]),
        "reverse-order": bag(
            [Cell(b"\x58", d2=1), Cell(b"\x01"), Cell(b"\xab\xcd", [1, 0])], roots=(2,)
        ),
        "duplicated-cell": bag(
            [Cell(b"\xab\xcd", [1, 2]), Cell(b"\x01"), Cell(b"\x01")]
        ),
        "zero-mask-over-leveled-child": bag(
            [Cell(b"", [1]), Cell(b"", [2]), pruned()]
        ),
        "mask-over-leveled-child": bag([Cell(b"", [1], d1=0x21), pruned()]),
        "merkle-zero-mask-over-pruned": bag(
            [Cell(merkle_proof_data(), [1], d1=0x09), pruned()]
        ),
        "merkle-mask-over-pruned": bag(
            [Cell(merkle_proof_data(), [1], d1=0x29), pruned()]
        ),
        "unreachable-cell": bag(
            [
                Cell(b"\xab\xcd", [1, 2]),
                Cell(b"\x01"),
                Cell(b"\x58", d2=1),
                Cell(b"\x77"),
            ]
        ),
    }
    return [
        {
            "fixture_id": name,
            "note": f"bag header boundary: {name}",
            "context": {"type": "cell", "boc": boc},
        }
        for name, boc in rows.items()
    ]


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit("the output must be a new file")
    rows = contexts()
    out.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))
    print(f"{len(rows)} contexts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
