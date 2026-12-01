#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
"""Emit dictionary-instruction contexts for the `vm` harness.

Every dictionary instruction family runs against dictionaries of every key
length class, including the deepest legal ones (a fork at every bit of a
1023-bit key), prefix-heavy and sparse sets, prefix-code dictionaries,
non-canonical labels and malformed nodes deep in the tree. `gas-sweep` takes
filled fixtures and emits the same contexts with gas limits that run out at
each point of the operation. Effects are filled only by the pinned C++
reference (`conformance.py create`); this script never computes an expected
value.

    vm_dict_depth_contexts.py contexts --profile full --seed 1 > ctx.jsonl
    vm_dict_depth_contexts.py gas-sweep --seed 1 --every 4 filled.jsonl > sweep.jsonl
    vm_dict_depth_contexts.py gas-sweep --seed 1 --every 0 \
        --exhaustive 'comb-n1023-canon-[0-9]+/DICTSET/0deepest$' filled.jsonl > deepest.jsonl

`full` is the local differential campaign (about 125,000 contexts); `campaign`
draws random key lengths and shapes from the seed; `regression` is the sample
frozen in `vm/tests/data/conformance/vm/fixtures/vm-dict-depth.jsonl`. The
contexts of a profile depend only on the profile and the seed.
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import re
import sys

sys.setrecursionlimit(20000)

MAX_CELL_BITS = 1023
BASE_GAS = 50_000_000


# --- cells and bags of cells -------------------------------------------------


class Cell:
    __slots__ = ("bits", "refs", "exotic")

    def __init__(self, bits: str = "", refs=(), exotic: bool = False):
        if len(bits) > MAX_CELL_BITS or len(refs) > 4:
            raise ValueError(f"cell overflow: {len(bits)} bits, {len(refs)} refs")
        self.bits = bits
        self.refs = tuple(refs)
        self.exotic = exotic


def level_mask(cell: Cell, memo: dict[int, int]) -> int:
    """The level mask of a cell: a pruned branch's own, else its children's union."""
    key = id(cell)
    if key not in memo:
        if cell.exotic and cell.bits[:8] == "00000001":
            memo[key] = int(cell.bits[8:16], 2)
        else:
            mask = 0
            for ref in cell.refs:
                mask |= level_mask(ref, memo)
            memo[key] = mask
    return memo[key]


def pruned_branch(seed: int) -> Cell:
    """A level-1 pruned branch: type 1, level mask 1, a 256-bit hash and a depth."""
    return Cell(ubits(1, 8) + ubits(1, 8) + ubits(seed, 256) + ubits(1, 16), exotic=True)


def cell_bytes(cell: Cell, index: dict[int, int], ref_size: int, levels: dict[int, int]) -> bytes:
    bits = cell.bits
    d1 = len(cell.refs) + (8 if cell.exotic else 0) + 32 * level_mask(cell, levels)
    d2 = (len(bits) + 7) // 8 + len(bits) // 8
    if len(bits) % 8:
        bits = bits + "1" + "0" * (7 - len(bits) % 8)
    data = int(bits, 2).to_bytes(len(bits) // 8, "big") if bits else b""
    refs = b"".join(index[id(r)].to_bytes(ref_size, "big") for r in cell.refs)
    return bytes([d1, d2]) + data + refs


def boc(root: Cell) -> str:
    """Single-root BOC without index or CRC; parents precede children."""
    order: list[Cell] = []
    seen: set[int] = set()
    stack = [(root, False)]
    while stack:
        cell, done = stack.pop()
        if done:
            order.append(cell)
            continue
        if id(cell) in seen:
            continue
        seen.add(id(cell))
        stack.append((cell, True))
        for ref in reversed(cell.refs):
            if id(ref) not in seen:
                stack.append((ref, False))
    order.reverse()
    index = {id(c): i for i, c in enumerate(order)}
    ref_size = max(1, (len(order).bit_length() + 7) // 8)
    levels: dict[int, int] = {}
    body = b"".join(cell_bytes(c, index, ref_size, levels) for c in order)
    off_size = max(1, (len(body).bit_length() + 7) // 8)
    head = bytes.fromhex("b5ee9c72") + bytes([ref_size, off_size])
    head += len(order).to_bytes(ref_size, "big") + (1).to_bytes(ref_size, "big")
    head += (0).to_bytes(ref_size, "big") + len(body).to_bytes(off_size, "big")
    head += (0).to_bytes(ref_size, "big")
    return base64.b64encode(head + body).decode()


def ubits(value: int, width: int) -> str:
    return format(value, "b").zfill(width) if width else ""


# --- dictionary labels -------------------------------------------------------


def label_modes(label: str, n: int) -> list[str]:
    """Every encoding of `label` (HmLabel ~len n), canonical first."""
    k = n.bit_length()
    same = len(label) > 0 and len(set(label)) == 1
    short = "0" + "1" * len(label) + "0" + label
    long = "10" + ubits(len(label), k) + label
    modes = []
    if same:
        uniform = "11" + label[0] + ubits(len(label), k)
        if len(label) > 1 and k < 2 * len(label) - 1:
            modes = [uniform, long, short]
        elif k < len(label):
            modes = [long, uniform, short]
        else:
            modes = [short, long, uniform]
    elif k < len(label):
        modes = [long, short]
    else:
        modes = [short, long]
    if len(label) == 0:
        modes = [short] + [m for m in modes if m != short]
    return [m for m in dict.fromkeys(modes) if len(m) <= MAX_CELL_BITS]


class Encoder:
    """Chooses label encodings: canonical, or a random valid alternative."""

    def __init__(self, rng: random.Random | None = None, rate: float = 0.0):
        self.rng = rng
        self.rate = rate

    def label(self, label: str, n: int, room: int) -> str:
        modes = [m for m in label_modes(label, n) if len(m) <= room]
        if not modes:
            raise ValueError(f"no label encoding of {len(label)} bits fits")
        if self.rng is not None and len(modes) > 1 and self.rng.random() < self.rate:
            return self.rng.choice(modes[1:])
        return modes[0]


class Value:
    __slots__ = ("bits", "refs")

    def __init__(self, bits: str = "", refs=()):
        self.bits = bits
        self.refs = tuple(refs)

    def slice_cell(self) -> Cell:
        return Cell(self.bits, self.refs)


def common_prefix(keys: list[str]) -> str:
    first, last = min(keys), max(keys)
    i = 0
    while i < len(first) and i < len(last) and first[i] == last[i]:
        i += 1
    return first[:i]


def build_fixed(items: dict[str, Value], n: int, enc: Encoder) -> Cell | None:
    """Hashmap n X with the given keys (all of length n)."""
    if not items:
        return None

    # Each entry carries the remaining key bits and the full key of its value.
    def build(entries: list[tuple[str, str]], m: int) -> Cell:
        suffixes = [s for s, _ in entries]
        prefix = common_prefix(suffixes) if len(suffixes) > 1 else suffixes[0]
        rest = m - len(prefix)
        if rest == 0:
            value = items[entries[0][1]]
            label = enc.label(prefix, m, MAX_CELL_BITS - len(value.bits))
            return Cell(label + value.bits, value.refs)
        cut = len(prefix) + 1
        left = build([(s[cut:], f) for s, f in entries if s[len(prefix)] == "0"], rest - 1)
        right = build([(s[cut:], f) for s, f in entries if s[len(prefix)] == "1"], rest - 1)
        return Cell(enc.label(prefix, m, MAX_CELL_BITS), (left, right))

    return build([(k, k) for k in sorted(items)], n)


def build_pfx(items: dict[str, Value], n: int, enc: Encoder) -> Cell | None:
    """PfxHashmap n X with a prefix-free set of keys of at most n bits."""
    if not items:
        return None

    def build(entries: list[tuple[str, str]], m: int) -> Cell:
        suffixes = [s for s, _ in entries]
        if len(entries) == 1:
            value = items[entries[0][1]]
            prefix = suffixes[0]
            label = enc.label(prefix, m, MAX_CELL_BITS - 1 - len(value.bits))
            return Cell(label + "0" + value.bits, value.refs)
        prefix = common_prefix(suffixes)
        cut = len(prefix) + 1
        left = build([(s[cut:], f) for s, f in entries if s[len(prefix)] == "0"], m - cut)
        right = build([(s[cut:], f) for s, f in entries if s[len(prefix)] == "1"], m - cut)
        return Cell(enc.label(prefix, m, MAX_CELL_BITS - 1) + "1", (left, right))

    return build([(k, k) for k in sorted(items)], n)


# --- key sets ----------------------------------------------------------------


def flip(bit: str) -> str:
    return "1" if bit == "0" else "0"


def rand_bits(rng: random.Random, length: int) -> str:
    return "".join(rng.choice("01") for _ in range(length))


def comb_keys(n: int, spine: str, rng: random.Random | None) -> list[str]:
    """A fork at every bit of `spine`: the spine plus one key leaving it at each depth."""
    keys = {spine}
    for i in range(n):
        length = n - i - 1
        if rng is None:
            tail = "0" * length
        elif length > 900:
            # a long random label would not fit in a leaf cell
            tail = rng.choice("01") * length
        else:
            tail = rand_bits(rng, length)
        keys.add(spine[:i] + flip(spine[i]) + tail)
    return sorted(keys)


def shape_keys(shape: str, n: int, rng: random.Random) -> list[str]:
    if shape == "comb":
        return comb_keys(n, "1" * n, None)
    if shape == "comb0":
        return comb_keys(n, "0" * n, None)
    if shape == "combrand":
        return comb_keys(n, rand_bits(rng, n), rng)
    if shape == "single":
        return [rand_bits(rng, n)]
    if shape == "sparse":
        return sorted({rand_bits(rng, n) for _ in range(rng.randint(2, 6))})
    if shape == "dense":
        count = min(1 << n, 64)
        if (1 << n) <= 64:
            return [ubits(i, n) for i in range(1 << n)]
        return sorted({rand_bits(rng, n) for _ in range(count)})
    if shape == "prefixheavy":
        head = rand_bits(rng, max(0, n - min(n, 6)))
        return sorted({head + rand_bits(rng, n - len(head)) for _ in range(rng.randint(2, 12))})
    if shape == "halfcomb":
        # deep spine for the first half, sparse below
        half = n // 2
        spine = rand_bits(rng, n)
        keys = set(comb_keys(half, spine[:half], rng)) if half else {""}
        return sorted({k + rand_bits(rng, n - half) for k in keys} | {spine})
    raise ValueError(shape)


def pfx_shape_keys(shape: str, n: int, rng: random.Random) -> list[str]:
    """Prefix-free key sets (lengths at most n)."""
    if shape == "pfxcomb":
        # `i` ones then a zero, and the all-ones key: a fork at every depth
        return sorted({"1" * i + "0" for i in range(n)} | {"1" * n})
    if shape == "pfxcombrand":
        spine = rand_bits(rng, n)
        keys = {spine}
        for i in range(n):
            keys.add(spine[:i] + flip(spine[i]) + rand_bits(rng, rng.randint(0, min(3, n - i - 1))))
        return sorted(keys)
    if shape == "pfxsparse":
        keys: set[str] = set()
        for _ in range(rng.randint(1, 8)):
            k = rand_bits(rng, rng.randint(0, n))
            if all(not k.startswith(o) and not o.startswith(k) for o in keys):
                keys.add(k)
        return sorted(keys)
    raise ValueError(shape)


# --- stack items and contexts ------------------------------------------------


def integer(value: int) -> dict:
    return {"type": "int", "value": str(value)}


def null() -> dict:
    return {"type": "null"}


def cell_item(cell: Cell | None) -> dict:
    return null() if cell is None else {"type": "cell", "boc": boc(cell)}


def slice_item(bits: str, refs=()) -> dict:
    return {"type": "slice", "boc": boc(Cell(bits, refs))}


def code_cell(hexcode: str) -> str:
    data = bytes.fromhex(hexcode)
    bits = "".join(format(b, "08b") for b in data)
    return boc(Cell(bits))


def context(code: str, stack: list, gas: int = BASE_GAS) -> dict:
    return {
        "code": code_cell(code),
        "global_version": 16,
        "stack": stack,
        "gas": {"limit": gas, "max": gas},
    }


def signed_of(bits: str) -> int | None:
    if not bits:
        return None
    value = int(bits, 2)
    return value - (1 << len(bits)) if bits[0] == "1" else value


def unsigned_of(bits: str) -> int:
    return int(bits, 2) if bits else 0


# Opcodes. Fixed-key families: (name, opcode, key kind, value kind).
# key kind: s slice, i signed integer, u unsigned integer.
# value kind: s slice, c cell, b builder, oc optional cell, - none.
SET_FAMILIES = {
    "SET": 0xF412,
    "SETGET": 0xF41A,
    "REPLACE": 0xF422,
    "REPLACEGET": 0xF42A,
    "ADD": 0xF432,
    "ADDGET": 0xF43A,
}
SETB_FAMILIES = {
    "SETB": 0xF441,
    "SETGETB": 0xF445,
    "REPLACEB": 0xF449,
    "REPLACEGETB": 0xF44D,
    "ADDB": 0xF451,
    "ADDGETB": 0xF455,
}
KINDS = ("s", "i", "u")
KIND_PREFIX = {"s": "", "i": "I", "u": "U"}


def fixed_ops() -> list[tuple[str, int, str, str]]:
    ops = []
    for name, base in SET_FAMILIES.items():
        for j, kind in enumerate(KINDS):
            ops.append((f"DICT{KIND_PREFIX[kind]}{name}", base + 2 * j, kind, "s"))
            ops.append((f"DICT{KIND_PREFIX[kind]}{name}REF", base + 2 * j + 1, kind, "c"))
    for name, base in SETB_FAMILIES.items():
        for j, kind in enumerate(KINDS):
            ops.append((f"DICT{KIND_PREFIX[kind]}{name}", base + j, kind, "b"))
    for j, kind in enumerate(KINDS):
        ops.append((f"DICT{KIND_PREFIX[kind]}GET", 0xF40A + 2 * j, kind, "-"))
        ops.append((f"DICT{KIND_PREFIX[kind]}GETREF", 0xF40B + 2 * j, kind, "-"))
        ops.append((f"DICT{KIND_PREFIX[kind]}DEL", 0xF459 + j, kind, "-"))
        ops.append((f"DICT{KIND_PREFIX[kind]}DELGET", 0xF462 + 2 * j, kind, "-"))
        ops.append((f"DICT{KIND_PREFIX[kind]}DELGETREF", 0xF463 + 2 * j, kind, "-"))
        ops.append((f"DICT{KIND_PREFIX[kind]}GETOPTREF", 0xF469 + j, kind, "-"))
        ops.append((f"DICT{KIND_PREFIX[kind]}SETGETOPTREF", 0xF46D + j, kind, "oc"))
        for k, near in enumerate(("GETNEXT", "GETNEXTEQ", "GETPREV", "GETPREVEQ")):
            ops.append((f"DICT{KIND_PREFIX[kind]}{near}", 0xF474 + 4 * j + k, kind, "-"))
        ops.append((f"SUBDICT{KIND_PREFIX[kind]}GET", 0xF4B1 + j, kind, "l"))
        ops.append((f"SUBDICT{KIND_PREFIX[kind]}RPGET", 0xF4B5 + j, kind, "l"))
    return ops


MINMAX_OPS = [
    (f"DICT{p}{KIND_PREFIX[kind]}{fam}{ref}", base + 2 * j + r)
    for p, fam, base in (("", "MIN", 0xF482), ("", "MAX", 0xF48A), ("REM", "MIN", 0xF492), ("REM", "MAX", 0xF49A))
    for j, kind in enumerate(KINDS)
    for r, ref in enumerate(("", "REF"))
]
PFX_OPS = [
    ("PFXDICTSET", 0xF470, "s"),
    ("PFXDICTREPLACE", 0xF471, "s"),
    ("PFXDICTADD", 0xF472, "s"),
    ("PFXDICTDEL", 0xF473, "-"),
    ("PFXDICTGETQ", 0xF4A8, "-"),
    ("PFXDICTGET", 0xF4A9, "-"),
]

# NEWC; STSLICE; BLKSWAP 3,1 turns [k D n s] into [b k D n].
TO_BUILDER = "c8ce5520"


def key_item(bits: str, kind: str, n: int) -> dict | None:
    if kind == "s":
        return slice_item(bits)
    # A key length outside the integer key range still gets an integer key, so
    # that the instruction's range checks run.
    if kind == "i":
        if n == 0 or n > 257:
            return integer(0)
        return integer(signed_of(bits))
    if n > 256:
        return integer(0)
    return integer(unsigned_of(bits))


def out_of_range_key(kind: str, n: int) -> dict | None:
    """An integer key one past the representable range of an `n`-bit key (the
    stack holds 257-bit signed integers, so not for the widest keys)."""
    if kind == "i" and 0 < n <= 256:
        return integer(1 << (n - 1))
    if kind == "u" and n <= 255:
        return integer(1 << n)
    return None


def value_for(rng: random.Random, mode: str) -> Value:
    if mode == "big":
        return Value(rand_bits(rng, rng.choice((900, 1000, 1015, 1023))))
    if mode == "refs":
        return Value(rand_bits(rng, rng.randint(0, 16)), [Cell(rand_bits(rng, 8)) for _ in range(rng.randint(1, 4))])
    return Value(ubits(0xB2, 8))


# --- malformed dictionaries --------------------------------------------------


def corrupt(root: Cell, path: str, kind: str, n: int) -> Cell:
    """Copy of `root` with the node reached by following `path` (fork choices) damaged.

    Only reached nodes are rebuilt, so the rest of the tree is shared."""
    chain = [root]
    for bit in path:
        node = chain[-1]
        if len(node.refs) < 2:
            break
        chain.append(node.refs[int(bit)])
    target = chain[-1]
    if kind == "onebref" and target.refs:
        bad = Cell(target.bits, target.refs[:1])
    elif kind == "norefs":
        bad = Cell(target.bits, ())
    elif kind == "threerefs" and len(target.refs) == 2:
        bad = Cell(target.bits, target.refs + (Cell(""),))
    elif kind == "longlabel":
        # a long label whose length exceeds every legal one at this depth
        k = max(1, n.bit_length())
        bad = Cell("10" + "1" * k, target.refs)
    elif kind == "truncated":
        bad = Cell(target.bits[: max(0, len(target.bits) // 2)], target.refs)
    elif kind == "extrabits":
        room = MAX_CELL_BITS - len(target.bits)
        bad = Cell(target.bits + "1" * min(room, 5), target.refs)
    elif kind == "empty":
        bad = Cell("", ())
    else:
        bad = Cell(target.bits + "0", target.refs) if len(target.bits) < MAX_CELL_BITS else target
    # rebuild upwards
    node = bad
    for depth in range(len(chain) - 2, -1, -1):
        parent = chain[depth]
        bit = int(path[depth])
        refs = list(parent.refs)
        refs[bit] = node
        node = Cell(parent.bits, refs)
    return node


CORRUPTIONS = ("onebref", "norefs", "threerefs", "longlabel", "truncated", "extrabits", "empty", "tailbit")


# --- case generation ---------------------------------------------------------


class Emitter:
    def __init__(self, out):
        self.out = out
        self.count = 0
        self.ids: set[str] = set()

    def emit(self, name: str, code: str, stack: list, gas: int = BASE_GAS) -> None:
        if name in self.ids:
            raise ValueError(f"duplicate fixture id {name}")
        self.ids.add(name)
        self.out.write(json.dumps({"fixture_id": name, "context": context(code, stack, gas)}) + "\n")
        self.count += 1


def probe_keys(keys: list[str], n: int, rng: random.Random, deep_spine: str | None) -> list[tuple[str, str]]:
    """(tag, key) probes: present keys, deepest key, and absent keys leaving the tree at varied depths."""
    present = set(keys)
    probes: list[tuple[str, str]] = []
    if deep_spine is not None:
        probes.append(("deepest", deep_spine))
    for key in rng.sample(keys, min(2, len(keys))):
        probes.append(("present", key))
    if n:
        for depth in sorted({0, n // 2, max(0, n - 1), rng.randrange(n)}):
            base = deep_spine if deep_spine is not None else rng.choice(keys)
            cand = base[:depth] + flip(base[depth]) + rand_bits(rng, n - depth - 1)
            if cand not in present:
                probes.append((f"absent{depth}", cand))
        cand = rand_bits(rng, n)
        if cand not in present:
            probes.append(("absentrand", cand))
    elif "" not in present:
        probes.append(("absent", ""))
    return probes


def emit_fixed(em: Emitter, tag: str, root: Cell | None, n: int, keys: list[str], spine: str | None,
               rng: random.Random, ops: list, op_rate: float, nvar: bool) -> None:
    dict_item = cell_item(root)
    probes = probe_keys(keys, n, rng, spine) if keys else [("absent", rand_bits(rng, n))]
    for name, opcode, kind, value_kind in ops:
        if op_rate < 1.0 and rng.random() > op_rate:
            continue
        extra = out_of_range_key(kind, n) if value_kind != "l" else None
        kprobes = probes + ([("keyrange", probes[0][1])] if extra is not None else [])
        for pi, (ptag, key) in enumerate(kprobes):
            item = extra if ptag == "keyrange" else key_item(key, kind, n)
            code = f"{opcode:04x}"
            if value_kind == "s":
                value = value_for(rng, rng.choice(("small", "small", "big", "refs")))
                stack = [slice_item(value.bits, value.refs), item, dict_item, integer(n)]
            elif value_kind == "c":
                stack = [cell_item(Cell(rand_bits(rng, 8))), item, dict_item, integer(n)]
            elif value_kind == "b":
                value = value_for(rng, rng.choice(("small", "big")))
                stack = [item, dict_item, integer(n), slice_item(value.bits)]
                code = TO_BUILDER + code
            elif value_kind == "oc":
                choice = rng.random() < 0.5
                stack = [cell_item(Cell(rand_bits(rng, 8))) if choice else null(), item, dict_item, integer(n)]
            elif value_kind == "l":
                if kind == "s":
                    plen = rng.randint(0, n)
                    stack = [slice_item(key[:plen]), integer(plen), dict_item, integer(n)]
                else:
                    plen = rng.randint(0, n)
                    pbits = key[:plen]
                    if kind == "i":
                        if plen == 0 or plen > 257:
                            continue
                        stack = [integer(signed_of(pbits)), integer(plen), dict_item, integer(n)]
                    else:
                        if plen > 256:
                            continue
                        stack = [integer(unsigned_of(pbits)), integer(plen), dict_item, integer(n)]
            else:
                stack = [item, dict_item, integer(n)]
            em.emit(f"{tag}/{name}/{pi}{ptag}", code, stack)
    for name, opcode in MINMAX_OPS:
        if op_rate < 1.0 and rng.random() > op_rate:
            continue
        em.emit(f"{tag}/{name}", f"{opcode:04x}", [dict_item, integer(n)])
    if nvar and n:
        # the dictionary read with a different key length
        for other in sorted({n - 1, min(1023, n + 1), max(0, n // 2)} - {n}):
            key = spine if spine is not None else keys[0]
            fitted = (key + "0" * other)[:other]
            em.emit(f"{tag}/n{other}/DICTSET", "f412",
                    [slice_item("10110010"), slice_item(fitted), dict_item, integer(other)])
            em.emit(f"{tag}/n{other}/DICTDEL", "f459", [slice_item(fitted), dict_item, integer(other)])
            em.emit(f"{tag}/n{other}/DICTGETNEXT", "f474", [slice_item(fitted), dict_item, integer(other)])
            em.emit(f"{tag}/n{other}/DICTMAX", "f48a", [dict_item, integer(other)])


def emit_pfx(em: Emitter, tag: str, root: Cell | None, n: int, keys: list[str], rng: random.Random,
             op_rate: float) -> None:
    dict_item = cell_item(root)
    present = set(keys)
    probes: list[tuple[str, str]] = []
    if keys:
        deepest = max(keys, key=len)
        probes.append(("deepest", deepest))
        for key in rng.sample(keys, min(2, len(keys))):
            probes.append(("present", key))
        # a proper prefix of a key, an extension of a key, and keys leaving at varied depths
        if len(deepest) > 1:
            probes.append(("prefixof", deepest[: rng.randrange(1, len(deepest))]))
        if len(deepest) < n:
            probes.append(("extends", deepest + rand_bits(rng, rng.randint(1, n - len(deepest)))))
        for depth in sorted({0, len(deepest) // 2, max(0, len(deepest) - 1)}):
            if depth < len(deepest):
                cand = deepest[:depth] + flip(deepest[depth]) + rand_bits(rng, rng.randint(0, n - depth - 1))
                if cand not in present:
                    probes.append((f"leave{depth}", cand))
    probes.append(("rand", rand_bits(rng, rng.randint(0, n))))
    if n < 1023:
        probes.append(("toolong", rand_bits(rng, n + 1)))
    for name, opcode, value_kind in PFX_OPS:
        if op_rate < 1.0 and rng.random() > op_rate:
            continue
        for pi, (ptag, key) in enumerate(probes):
            if value_kind == "s":
                value = value_for(rng, rng.choice(("small", "small", "big", "refs")))
                stack = [slice_item(value.bits, value.refs), slice_item(key), dict_item, integer(n)]
            elif name.startswith("PFXDICTGET"):
                # the lookup key is followed by more bits
                stack = [slice_item(key + rand_bits(rng, min(rng.randint(0, 8), 1023 - len(key)))), dict_item,
                         integer(n)]
            else:
                stack = [slice_item(key), dict_item, integer(n)]
            em.emit(f"{tag}/{name}/{pi}{ptag}", f"{opcode:04x}", stack)


def values_for_keys(keys: list[str], n: int, rng: random.Random, mode: str) -> dict[str, Value]:
    items = {}
    for key in keys:
        room = MAX_CELL_BITS - (2 * n + 4)
        if mode == "big" and room > 16:
            items[key] = Value(rand_bits(rng, rng.randint(1, room)))
        elif mode == "refs":
            items[key] = Value(rand_bits(rng, 4), [Cell(rand_bits(rng, 8))])
        else:
            items[key] = Value(ubits(0xB2, 8))
    return items


FULL_LENGTHS = (0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 257, 511, 512, 767, 1022, 1023)
REGRESSION_LENGTHS = (0, 1, 2, 8, 64, 255, 256, 257, 1022, 1023)
REGRESSION_SHAPES = ("comb", "combrand", "single", "sparse", "dense", "prefixheavy")
FIXED_SHAPES = ("comb", "comb0", "combrand", "single", "sparse", "dense", "prefixheavy", "halfcomb")
PFX_SHAPES = ("pfxcomb", "pfxcombrand", "pfxsparse")


def generate(profile: str, seed: int, out) -> int:
    em = Emitter(out)
    rng = random.Random(f"{profile}:{seed}")
    ops = fixed_ops()
    pfx_rates = (1.0, 0.5)
    sparse_corruptions = False
    if profile == "full":
        plans = [(n, shape) for n in FULL_LENGTHS for shape in FIXED_SHAPES]
        pfx_plans = [(n, shape) for n in FULL_LENGTHS for shape in PFX_SHAPES]
        deep_rate, shallow_rate = 1.0, 0.35
        corrupt_lengths = (8, 64, 256, 1023)
    elif profile == "regression":
        # the frozen regression family: every class above, sampled
        plans = [(n, shape) for n in REGRESSION_LENGTHS for shape in REGRESSION_SHAPES]
        pfx_plans = [(n, shape) for n in REGRESSION_LENGTHS for shape in PFX_SHAPES]
        deep_rate, shallow_rate = 0.12, 0.03
        pfx_rates = (0.3, 0.15)
        corrupt_lengths = (8, 1023)
        sparse_corruptions = True
    elif profile == "campaign":
        lengths = [rng.randint(0, 1023) for _ in range(40)] + [1023, 1022, 1, 0]
        plans = [(n, rng.choice(FIXED_SHAPES)) for n in lengths for _ in range(3)]
        pfx_plans = [(n, rng.choice(PFX_SHAPES)) for n in lengths for _ in range(2)]
        deep_rate, shallow_rate = 1.0, 0.6
        corrupt_lengths = tuple(sorted({rng.randint(1, 1023) for _ in range(6)} | {1023}))
    else:
        raise ValueError(profile)
    for idx, (n, shape) in enumerate(plans):
        if n == 0 and shape not in ("single", "dense"):
            continue
        keys = shape_keys(shape, n, rng)
        spine = None
        if shape in ("comb", "comb0", "combrand", "halfcomb"):
            spine = {"comb": "1" * n, "comb0": "0" * n}.get(shape) or max(
                keys, key=lambda k: sum(1 for o in keys if o[: len(k) // 2] == k[: len(k) // 2]))
        for variant in ("canon", "noncanon", "big") if n >= 255 else ("canon", "noncanon"):
            if variant == "big" and shape not in ("comb", "combrand"):
                continue
            vrng = random.Random(f"{profile}:{seed}:{idx}:{variant}")
            enc = Encoder(vrng, 0.5) if variant == "noncanon" else Encoder()
            items = values_for_keys(keys, n, vrng, "big" if variant == "big" else rng.choice(("small", "refs")))
            try:
                root = build_fixed(items, n, enc)
            except ValueError:
                continue
            deep = shape.startswith("comb") or shape == "halfcomb"
            rate = deep_rate if deep and variant == "canon" else shallow_rate
            emit_fixed(em, f"{profile}{seed}-{shape}-n{n}-{variant}-{idx}", root, n, keys, spine, vrng, ops, rate,
                       variant == "canon")
    for idx, (n, shape) in enumerate(pfx_plans):
        keys = pfx_shape_keys(shape, n, rng)
        for variant in ("canon", "noncanon"):
            vrng = random.Random(f"{profile}:{seed}:pfx{idx}:{variant}")
            enc = Encoder(vrng, 0.5) if variant == "noncanon" else Encoder()
            items = values_for_keys(keys, n, vrng, "small")
            try:
                root = build_pfx(items, n, enc)
            except ValueError:
                continue
            emit_pfx(em, f"{profile}{seed}-{shape}-n{n}-{variant}-{idx}", root, n, keys, vrng,
                     pfx_rates[0] if variant == "canon" else pfx_rates[1])
    # malformed nodes at varied depths of the deepest dictionaries
    for n in corrupt_lengths:
        crng = random.Random(f"{profile}:{seed}:corrupt:{n}")
        keys = comb_keys(n, "1" * n, None)
        root = build_fixed({k: Value(ubits(0xB2, 8)) for k in keys}, n, Encoder())
        pkeys = sorted({"1" * i + "0" for i in range(n)} | {"1" * n})
        proot = build_pfx({k: Value(ubits(0xB2, 8)) for k in pkeys}, n, Encoder())
        depths = {0, n // 2, n} if sparse_corruptions else {
            0, 1, n // 2, max(0, n - 2), max(0, n - 1), n, crng.randrange(n + 1)}
        for depth in sorted(depths):
            for kind in CORRUPTIONS:
                bad = corrupt(root, "1" * depth, kind, n - depth)
                tag = f"{profile}{seed}-corrupt-n{n}-d{depth}-{kind}"
                d = cell_item(bad)
                deepest = "1" * n
                em.emit(f"{tag}/DICTSET", "f412", [slice_item("10110010"), slice_item(deepest), d, integer(n)])
                em.emit(f"{tag}/DICTADD", "f432", [slice_item("10110010"), slice_item(deepest[:-1] + "0" if n else ""),
                                                   d, integer(n)])
                em.emit(f"{tag}/DICTREPLACEGET", "f42a", [slice_item("1011"), slice_item(deepest), d, integer(n)])
                em.emit(f"{tag}/DICTDEL", "f459", [slice_item(deepest), d, integer(n)])
                em.emit(f"{tag}/DICTDELGET", "f462", [slice_item(deepest), d, integer(n)])
                em.emit(f"{tag}/DICTGET", "f40a", [slice_item(deepest), d, integer(n)])
                if n:
                    em.emit(f"{tag}/DICTGETNEXT", "f474", [slice_item("1" * (n - 1) + "0"), d, integer(n)])
                    em.emit(f"{tag}/DICTGETPREV", "f476", [slice_item(deepest), d, integer(n)])
                em.emit(f"{tag}/DICTMAX", "f48a", [d, integer(n)])
                em.emit(f"{tag}/DICTREMMAX", "f49a", [d, integer(n)])
                em.emit(f"{tag}/DICTREMMIN", "f492", [d, integer(n)])
                em.emit(f"{tag}/SUBDICTGET", "f4b1", [slice_item(deepest[: n // 2 + 1]), integer(n // 2 + 1) if n else
                                                      integer(0), d, integer(n)])
                pbad = corrupt(proot, "1" * depth, kind, n - depth)
                p = cell_item(pbad)
                em.emit(f"{tag}/PFXDICTSET", "f470", [slice_item("1011"), slice_item("1" * n), p, integer(n)])
                em.emit(f"{tag}/PFXDICTADD", "f472", [slice_item("1011"), slice_item("1" * max(0, n - 1)), p,
                                                      integer(n)])
                em.emit(f"{tag}/PFXDICTDEL", "f473", [slice_item("1" * n), p, integer(n)])
                em.emit(f"{tag}/PFXDICTGETQ", "f4a8", [slice_item("1" * n), p, integer(n)])
    emit_pfx_ref_cursor(em, f"{profile}{seed}")
    emit_pruned_subdict(em, f"{profile}{seed}")
    emit_empty_dicts(em, f"{profile}{seed}", ops)
    emit_subdict_widths(em, f"{profile}{seed}")
    return em.count


# prefix widths at and past each SUBDICT* key limit: 257 signed, 256 unsigned, 1023 slice
SUBDICT_WIDTHS = (256, 257, 258, 1023, 1024)


def emit_subdict_widths(em: Emitter, tag: str) -> None:
    """Every SUBDICT* form with a prefix width at and past the limits of its key
    kind, on a null and a non-null 1023-bit dictionary: the width is range
    checked against the kind's limit before the dictionary is looked at."""
    n = 1023
    leaf = build_fixed({"1" * n: Value(ubits(0xB2, 8))}, n, Encoder())
    for root_name, root in (("null", null()), ("leaf", cell_item(leaf))):
        for name, opcode, kind in SUBDICT_OPS:
            for width in SUBDICT_WIDTHS:
                key = slice_item("1" * min(width, MAX_CELL_BITS)) if kind == "s" else integer(0)
                em.emit(f"{tag}-subdictwidth/{name}/{root_name}-k{width}", opcode,
                        [key, integer(width), root, integer(n)])


EMPTY_LENGTHS = (0, 1, 8, 64, 256, 257, 1023)


def emit_empty_dicts(em: Emitter, tag: str, ops: list) -> None:
    """Every fixed-length instruction on an empty dictionary (a null root), the
    zero-bit one included: look-ups report absence, the setting forms add."""
    for n in EMPTY_LENGTHS:
        rng = random.Random(f"{tag}:empty:{n}")
        emit_fixed(em, f"{tag}-empty-n{n}", None, n, [], None, rng, ops, 1.0, False)
    # The sampled prefixes above leave out the integer SUBDICT* forms at width 0
    # (a signed prefix needs a bit) and at width 1023 (past the integer key
    # widths): their short prefixes still apply, so run them directly.
    for n, prefixes in ((0, ("",)), (1023, ("", "1"))):
        for name, opcode, kind in SUBDICT_OPS:
            if kind == "s":
                continue
            for prefix in prefixes:
                if kind == "i":
                    key = integer(signed_of(prefix) if prefix else 0)
                else:
                    key = integer(unsigned_of(prefix))
                em.emit(f"{tag}-empty-n{n}/{name}/intprefix-l{len(prefix)}", opcode,
                        [key, integer(len(prefix)), null(), integer(n)])


def emit_pfx_ref_cursor(em: Emitter, tag: str) -> None:
    """PFXDICTGET* on a key slice whose reference cursor has moved: the matched
    prefix keeps the key's reference position (an empty reference window there)."""
    # LDREF; s1 POP; ROTREV turns [D n s] into [s' D n], s' having consumed one reference
    consume_ref = "d43159"
    for name, opcode in (("PFXDICTGETQ", "f4a8"), ("PFXDICTGET", "f4a9")):
        for plen, keys in (("empty", {"": Value(ubits(0xB2, 8))}), ("onebit", {"1": Value(ubits(0xB2, 8)),
                                                                                 "0": Value(ubits(0xC3, 8))})):
            for n in (0, 1, 8) if plen == "empty" else (1, 8):
                root = build_pfx(keys, n, Encoder())
                for refs in (1, 2):
                    key = slice_item("1" + "0110", [Cell(ubits(i, 8)) for i in range(refs)])
                    em.emit(f"{tag}-pfxrefcursor/{name}/{plen}-n{n}-refs{refs}", consume_ref + opcode,
                            [cell_item(root), integer(n), key])
                key = slice_item("10110", [Cell("1")])
                em.emit(f"{tag}-pfxrefcursor/{name}/{plen}-n{n}-unconsumed", opcode, [key, cell_item(root), integer(n)])


SUBDICT_OPS = (
    ("SUBDICTGET", "f4b1", "s"),
    ("SUBDICTIGET", "f4b2", "i"),
    ("SUBDICTUGET", "f4b3", "u"),
    ("SUBDICTRPGET", "f4b5", "s"),
    ("SUBDICTIRPGET", "f4b6", "i"),
    ("SUBDICTURPGET", "f4b7", "u"),
)


def emit_pruned_subdict(em: Emitter, tag: str) -> None:
    """SUBDICT* on a dictionary whose root, or the child the prefix leads to, is a
    pruned branch, with gas that cannot pay for the load of that node and with
    ample gas: the load is charged before the pruned node is refused."""
    n = 8
    leaves = build_fixed({"0" * n: Value(ubits(0xB2, 8)), "1" * n: Value(ubits(0xC3, 8))}, n, Encoder())
    if leaves is None:
        raise ValueError("a two-key dictionary has a root")
    roots = {
        "root": pruned_branch(0xA5),
        "child": Cell(leaves.bits, (leaves.refs[0], pruned_branch(0x5A))),
    }
    for shape, root in roots.items():
        for prefix in ("", "1011", "0100", "1" * n):
            for name, opcode, kind in SUBDICT_OPS:
                if kind == "s":
                    key = slice_item(prefix)
                elif kind == "i":
                    key = integer(signed_of(prefix) if prefix else 0)
                else:
                    key = integer(unsigned_of(prefix))
                stack = [key, integer(len(prefix)), cell_item(root), integer(n)]
                for gas in (100, 200, BASE_GAS):
                    em.emit(f"{tag}-prunedsubdict/{name}/{shape}-l{len(prefix)}-{prefix or 'e'}-gas{gas}", opcode,
                            stack, gas)


# --- gas sweeps --------------------------------------------------------------


def gas_sweep(paths: list[str], seed: int, samples: int, stride: int, exhaustive: list[str], every: int,
              out) -> int:
    """Re-emit filled contexts with gas limits below the gas they used.

    A fixture whose id matches an `exhaustive` pattern gets every STRIDE-th
    limit below its gas (stride 25 reaches every charge point, since no charge
    is smaller); every EVERY-th other fixture gets SAMPLES random limits. Both
    always get the limits one and one instruction below the gas used, and 0."""
    patterns = [re.compile(p) for p in exhaustive]
    count = 0
    seen = 0
    for path in paths:
        blobs = {}
        blob_path = path[: -len(".jsonl")] + ".blobs.json"
        try:
            with open(blob_path, encoding="utf-8") as handle:
                blobs = json.load(handle)
        except FileNotFoundError:
            pass

        def inline(value):
            if isinstance(value, dict):
                if set(value) == {"blob"}:
                    return blobs[value["blob"]]
                return {k: inline(v) for k, v in value.items()}
            if isinstance(value, list):
                return [inline(v) for v in value]
            return value

        with open(path, encoding="utf-8") as handle:
            for line in handle:
                fixture = json.loads(line)
                fid = fixture["metadata"]["fixture_id"]
                if "/gas" in fid:
                    continue
                used = fixture["effects"]["gas_used"]
                if used <= 0:
                    continue
                rng = random.Random(f"gas:{seed}:{fid}")
                if any(p.search(fid) for p in patterns):
                    limits = set(range(0, used, stride))
                else:
                    seen += 1
                    if every == 0 or seen % every:
                        continue
                    limits = {rng.randrange(used) for _ in range(samples)}
                limits |= {used - 1, max(0, used - 26), 0}
                ctx = inline(fixture["context"])
                for limit in sorted(limits):
                    c = dict(ctx)
                    c["gas"] = {"limit": limit, "max": limit}
                    out.write(json.dumps({"fixture_id": f"{fid}/gas{limit}", "context": c}) + "\n")
                    count += 1
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("contexts", help="emit dictionary contexts")
    gen.add_argument("--profile", choices=("full", "regression", "campaign"), required=True)
    gen.add_argument("--seed", type=int, required=True)
    sweep = sub.add_parser("gas-sweep", help="emit lowered gas limits for filled fixtures")
    sweep.add_argument("--seed", type=int, required=True)
    sweep.add_argument("--samples", type=int, default=3)
    sweep.add_argument("--stride", type=int, default=25)
    sweep.add_argument("--exhaustive", action="append", default=[],
                       help="regular expression: matching fixture ids are swept every STRIDE gas")
    sweep.add_argument("--every", type=int, default=1,
                       help="sample every EVERY-th other fixture (0: only the exhaustive ones)")
    sweep.add_argument("fixtures", nargs="+")
    args = parser.parse_args()
    if args.command == "contexts":
        count = generate(args.profile, args.seed, sys.stdout)
    else:
        count = gas_sweep(args.fixtures, args.seed, args.samples, args.stride, args.exhaustive, args.every,
                          sys.stdout)
    print(f"{count} contexts", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
