#!/usr/bin/env python3
"""Differential VM fuzz over unsampled integers, arbitrary cell DAGs and control flow.

Three generated families run on the clean native reference and on this
repository's VM conformance target, both speaking the `vm` line protocol of
the shared conformance runner. Every context is built from (family, seed,
index) alone, so any case can be regenerated.

- `bigint`: initial stacks of integers whose bit length is drawn uniformly
  from 0..257 with uniformly random bits (not edge samples), long PUSHINT
  constants of every width, and random sequences of arithmetic, division,
  shift, fits, comparison and stack instructions, including the quiet prefix
  and random immediates.
- `celldag`: random cell DAGs with shared subtrees, 0..1023 data bits, 0..4
  references and depths drawn uniformly up to the 1024 depth limit, passed as
  cells, slices and c4, then walked by cell, slice, builder, hash, depth and
  size instructions with random widths.
- `control`: random nesting of inline and referenced continuations up to 48
  levels, with every conditional, loop, call, jump, exception, argument and
  control-register instruction family, driven by small random integers so
  loops, recursion and exceptions actually trigger, under small and large gas.

`run` compares every effect exactly (two refusals agree; a one-sided refusal is
a mismatch), writes a summary and the mismatching contexts. `freeze` writes
the contexts of selected cases with the reference effects, as fixture rows.
`regressions` freezes the authored contexts around the divergences found
(`regression_contexts`) and, given a target, reports how many it gets wrong.
"""

import argparse
import base64
import hashlib
import json
import random
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GENERATOR_VERSION = 1
FAMILIES = ("bigint", "celldag", "control")


class Cell:
    __slots__ = ("bits", "refs")

    def __init__(self, bits="", refs=()):
        if len(bits) > 1023 or len(refs) > 4:
            raise ValueError("cell overflow")
        self.bits = bits
        self.refs = list(refs)


def boc(root):
    """Standard bag of cells without index or checksum; shared cells once."""
    order, index = [], {}
    # Iterative post-order: chains are deeper than the interpreter's recursion limit.
    work = [(root, False)]
    while work:
        cell, expanded = work.pop()
        if expanded:
            order.append(cell)
            continue
        if id(cell) in index:
            continue
        index[id(cell)] = None
        work.append((cell, True))
        work.extend((ref, False) for ref in reversed(cell.refs) if id(ref) not in index)
    order.reverse()  # parents before children
    for i, cell in enumerate(order):
        index[id(cell)] = i
    n = len(order)
    size = max(1, (n.bit_length() + 7) // 8)
    payload = bytearray()
    for cell in order:
        bits = cell.bits
        full, rem = divmod(len(bits), 8)
        payload.append(len(cell.refs))
        payload.append(full * 2 + (1 if rem else 0))
        if rem:
            bits = bits + "1" + "0" * (7 - rem)
        payload += int(bits, 2).to_bytes(len(bits) // 8, "big") if bits else b""
        for ref in cell.refs:
            payload += index[id(ref)].to_bytes(size, "big")
    off = max(1, (len(payload).bit_length() + 7) // 8)
    head = bytearray(b"\xb5\xee\x9c\x72")
    head.append(size)
    head.append(off)
    head += (
        n.to_bytes(size, "big") + (1).to_bytes(size, "big") + (0).to_bytes(size, "big")
    )
    head += len(payload).to_bytes(off, "big") + (0).to_bytes(size, "big")
    return base64.b64encode(bytes(head + payload)).decode()


def bits_of(value, width):
    return format(value & ((1 << width) - 1), f"0{width}b") if width else ""


def hexbits(text):
    return "".join(format(int(c, 16), "04b") for c in text)


class Code:
    """Instruction stream that spills into a referenced tail cell when full."""

    def __init__(self):
        self.bits = ""
        self.refs = []

    def op(self, text, refs=()):
        """Append hexadecimal instruction text and the references it consumes."""
        self.bits += hexbits(text)
        self.refs += list(refs)

    def raw(self, bits, refs=()):
        """Append raw bits (binary text) and references."""
        self.bits += bits
        self.refs += list(refs)

    def cell(self):
        bits, refs = self.bits, self.refs
        while len(bits) > 1023 or len(refs) > 4:
            # Cut at a byte boundary into an implicit-jump tail; the cut may split an
            # instruction, which both implementations then decode the same way.
            cut = min(len(bits), 1016) // 8 * 8
            tail = Cell(bits[cut:][:1023], refs[3:][:4])
            bits, refs = bits[:cut], refs[:3] + [tail]
        return Cell(bits, refs)


def rand_int(rng):
    width = rng.randint(0, 257)
    if width == 0:
        return 0
    value = rng.getrandbits(width - 1) | (1 << (width - 1)) if width > 1 else 1
    value = value if rng.random() < 0.5 else -value
    return max(min(value, (1 << 256) - 1), -(1 << 256))


def int_item(value):
    return {"type": "int", "value": str(value)}


def pushint(code, value):
    if -5 <= value <= 10:
        code.op(format(0x70 + (value & 0xF), "02x"))
    elif -128 <= value <= 127:
        code.op("80" + format(value & 0xFF, "02x"))
    elif -(1 << 15) <= value < (1 << 15):
        code.op("81" + format(value & 0xFFFF, "04x"))
    else:
        length = 0
        while not -(1 << (8 * length + 18)) <= value < (1 << (8 * length + 18)):
            length += 1
        length = min(length, 30)
        code.raw("10000010" + bits_of(length, 5) + bits_of(value, 8 * length + 19))


ARITH = [
    "a0",
    "a1",
    "a2",
    "a3",
    "a4",
    "a5",
    "a8",
    "ac",
    "ad",
    "ae",
    "b0",
    "b1",
    "b2",
    "b3",
    "b600",
    "b601",
    "b602",
    "b603",
    "b608",
    "b609",
    "b60a",
    "b60b",
    "b8",
    "b9",
    "ba",
    "bb",
    "bc",
    "bd",
    "be",
    "bf",
    "c4",
    "c5",
    "b7a0",
    "b7a1",
    "b7a2",
    "b7a3",
    "b7a4",
    "b7a5",
    "b7a8",
    "b7ac",
    "b7ad",
    "b7ae",
    "b7b0",
    "b7b1",
    "b7b2",
    "b7b3",
    "b7b600",
    "b7b601",
    "b7b602",
    "b7b603",
    "b7b608",
    "b7b609",
    "b7b60b",
    "b7b8",
    "b7b9",
    "b7bf",
]
STACK = [
    "00",
    "01",
    "02",
    "03",
    "20",
    "21",
    "22",
    "30",
    "31",
    "58",
    "59",
    "5a",
    "5b",
    "5c",
    "5d",
    "60",
    "61",
    "62",
    "63",
    "64",
    "65",
    "66",
    "67",
    "68",
    "69",
    "6a",
    "6b",
]


def bigint_case(rng):
    code = Code()
    stack = [int_item(rand_int(rng)) for _ in range(rng.randint(0, 6))]
    if rng.random() < 0.1:
        stack.append({"type": "nan"})
    for _ in range(rng.randint(1, 14)):
        kind = rng.random()
        if kind < 0.25:
            code.op(rng.choice(ARITH))
        elif kind < 0.40:
            # division family: the mode byte (and an immediate shift) drawn uniformly
            prefix = "b7a9" if rng.random() < 0.3 else "a9"
            mode = rng.getrandbits(8)
            code.op(
                prefix
                + format(mode, "02x")
                + (
                    format(rng.getrandbits(8), "02x")
                    if mode & 0x30 == 0x30 or rng.random() < 0.2
                    else ""
                )
            )
        elif kind < 0.50:
            code.op(
                rng.choice(
                    [
                        "a6",
                        "a7",
                        "aa",
                        "ab",
                        "b4",
                        "b5",
                        "c0",
                        "c1",
                        "c2",
                        "c3",
                        "b7a6",
                        "b7a7",
                        "b7aa",
                        "b7ab",
                        "b7b4",
                        "b7b5",
                    ]
                )
                + format(rng.getrandbits(8), "02x")
            )
        elif kind < 0.62:
            pushint(code, rand_int(rng))
        elif kind < 0.68:
            pushint(code, rng.randint(-3, 300))
        elif kind < 0.74:
            code.op(rng.choice(["83", "84", "85"]) + format(rng.getrandbits(8), "02x"))
        else:
            code.op(rng.choice(STACK))
    return code.cell(), stack, None


def random_bits(rng, n):
    mode = rng.random()
    if mode < 0.1:
        return "0" * n
    if mode < 0.2:
        return "1" * n
    return bits_of(rng.getrandbits(n), n) if n else ""


def dag(rng, max_depth=1024):
    """A random DAG; nodes refer only to earlier nodes, so sharing is common.

    Depth stays within the 1024 limit: the native reference cannot represent a
    deeper cell, so it refuses such a context before execution.
    """
    shape = rng.random()
    if shape < 0.25:
        # a chain with a uniformly drawn depth up to the limit
        depth = rng.randint(0, max_depth)
        cell = Cell(random_bits(rng, rng.randint(0, 1023)))
        for _ in range(depth):
            refs = [cell] if rng.random() < 0.8 else [cell, cell]
            cell = Cell(random_bits(rng, rng.randint(0, 64)), refs)
        return cell
    nodes = []
    for _ in range(rng.randint(1, 48)):
        refs = [rng.choice(nodes) for _ in range(rng.randint(0, min(4, len(nodes))))]
        nodes.append(Cell(random_bits(rng, rng.randint(0, 1023)), refs))
    return nodes[-1]


CELLOPS = [
    "d0",
    "d1",
    "d4",
    "d5",
    "d730",
    "d731",
    "d732",
    "d733",
    "d734",
    "d735",
    "d736",
    "d737",
    "d739",
    "d73a",
    "d73b",
    "d741",
    "d742",
    "d743",
    "d749",
    "d74a",
    "d74b",
    "d74c",
    "d74d",
    "d74e",
    "d74f",
    "d760",
    "d761",
    "d764",
    "d765",
    "d766",
    "d767",
    "d768",
    "d769",
    "d76a",
    "f900",
    "f901",
    "f940",
    "f941",
    "f942",
    "f943",
    "c8",
    "c9",
    "cc",
    "cd",
    "ce",
    "cf31",
    "cf32",
    "cf35",
    "cf36",
    "cf37",
    "cf38",
    "cf39",
    "cf3a",
    "cf3b",
    "cf3c",
    "cf3d",
    "cf3e",
    "cf3f",
    "ed44",
    "ed54",
    "ed4f",
    "f80f",
    "ef",
]


# Slice-preserving walk steps: each leaves a slice on top, results below it.
WALK = (
    "20d74a93d430d0de",  # DUP SREFS PUSHCONT { LDREF DROP CTOS } IF: descend into the first reference
    "20d74a71bc93d74dd0de",  # ... SREFS 1 GREATER ...: descend into the second reference
    "20d74a73bc93d74fd0de",  # ... SREFS 3 GREATER ...: descend into the fourth reference
    "20d76401",  # DUP SDEPTH SWAP
    "20f90101",  # DUP HASHSU SWAP
    "20d74b58",  # DUP SBITREFS ROT
    "20810400f9435502",  # DUP PUSHINT 1024 SDATASIZE, BLKSWAP 1,3
)


def walk_case(rng, code):
    code.op("d0")
    for _ in range(rng.randint(1, 40)):
        step = rng.random()
        if step < 0.75:
            code.op(rng.choice(WALK))
        elif step < 0.9:
            # LDU/LDI of a random width: the value below, the rest of the slice on top
            code.op(
                rng.choice(["d3", "d2"])
                + format(rng.choice([rng.getrandbits(5), rng.getrandbits(8)]), "02x")
            )
        else:
            # SDSKIPFIRST/SDCUTFIRST/SDSKIPLAST/SDCUTLAST by a random bit count
            pushint(code, rng.randint(0, 300))
            code.op(rng.choice(["d731", "d730", "d733", "d732"]))


def celldag_case(rng):
    code = Code()
    stack = []
    for _ in range(rng.randint(1, 4)):
        root = dag(rng)
        kind = "cell" if rng.random() < 0.6 else "slice"
        stack.append({"type": kind, "boc": boc(root)})
    data = boc(dag(rng)) if rng.random() < 0.5 else None
    if stack[-1]["type"] == "cell" and rng.random() < 0.5:
        walk_case(rng, code)
        return code.cell(), stack, data
    for _ in range(rng.randint(1, 16)):
        kind = rng.random()
        if kind < 0.55:
            code.op(rng.choice(CELLOPS))
        elif kind < 0.75:
            code.op(
                rng.choice(
                    ["cb", "ca", "d3", "d2", "d6", "d70b", "d70a", "d71c", "d71d"]
                )
                + format(rng.getrandbits(8), "02x")
            )
        elif kind < 0.85:
            pushint(code, rng.randint(0, 1100))
        elif kind < 0.90:
            # a cell reference pushed from the code itself
            code.op("88", [dag(rng, 1022)])
        else:
            code.op(rng.choice(STACK))
    return code.cell(), stack, data


FLOW = [
    "d8",
    "d9",
    "db30",
    "db31",
    "db32",
    "db34",
    "db35",
    "dc",
    "dd",
    "de",
    "df",
    "e0",
    "e1",
    "e2",
    "e304",
    "e305",
    "e308",
    "e309",
    "e30a",
    "e30b",
    "e4",
    "e5",
    "e6",
    "e7",
    "e8",
    "e9",
    "ea",
    "eb",
    "e314",
    "e315",
    "e316",
    "e317",
    "e318",
    "e319",
    "e31a",
    "e31b",
    "f2ff",
    "f2f0",
    "f2f1",
    "f2f2",
    "f2f3",
    "f2f4",
    "f2f5",
    "ed1e",
    "ed1f",
    "edf0",
    "edf1",
    "edf2",
    "edf3",
    "edf4",
    "edf5",
    "edf6",
    "edf7",
    "edf8",
    "edf9",
    "edfa",
    "edfb",
    "68",
    "69",
]
REFFLOW = ["db3c", "db3d", "db3e", "e300", "e301", "e302", "e303", "e30d", "e30e"]


def block(rng, depth, budget, size):
    """A random block; one nested construct per level reaches depth `budget`,
    and `size` (a one-element list) bounds the instructions of the whole tree."""
    code = Code()
    spine = rng.randint(0, 7)
    for item in range(rng.randint(1, 8)):
        size[0] -= 1
        kind = 0.0 if item == spine and depth < budget else rng.random()
        if size[0] <= 0 and kind < 0.42:
            kind = 0.5
        if kind < 0.3 and depth < budget:
            inner = block(rng, depth + 1, budget, size)
            body = inner.cell()
            if (
                rng.random() < 0.5
                and len(body.bits) % 8 == 0
                and len(body.bits) <= 15 * 8
                and len(body.refs) <= 3
            ):
                # inline PUSHCONT: 1000 1110 r(2) n(7) or the short 9x form
                nbytes = len(body.bits) // 8
                if not body.refs and nbytes <= 15:
                    code.op(format(0x90 + nbytes, "02x"))
                    code.raw(body.bits)
                else:
                    code.raw(
                        "1000111" + bits_of(len(body.refs), 2) + bits_of(nbytes, 7)
                    )
                    code.raw(body.bits, body.refs)
            else:
                code.op("8a", [body])  # PUSHREFCONT
            code.op(rng.choice(FLOW))
        elif kind < 0.42 and depth < budget:
            refs = [block(rng, depth + 1, budget, size).cell() for _ in range(2)]
            op = rng.choice(REFFLOW)
            code.op(op, refs[: 2 if op == "e30f" else 1])
        elif kind < 0.55:
            pushint(code, rng.choice([-1, 0, 1, 2, 3, rng.randint(-2, 40)]))
        elif kind < 0.65:
            code.op(
                rng.choice(["f2", "f2", "f3"]) + format(rng.getrandbits(8), "02x")
            )  # THROW*/TRYARGS
        elif kind < 0.72:
            code.op(
                rng.choice(["da", "db0", "ec", "ed0", "ed1"])
                + format(rng.getrandbits(8), "02x")[:2]
            )  # CALLXARGS, SETCONTARGS, RETURNARGS
        elif kind < 0.80:
            code.op(
                rng.choice(
                    ["ed4", "ed5", "ed6", "ed7", "ed8", "ed9", "eda", "edb", "edc"]
                )
                + rng.choice("0123457")
            )
        elif kind < 0.86:
            # recursion: a continuation that calls itself through a copy on the stack
            code.op("9" + "2" + "20d8")  # PUSHCONT { DUP EXECUTE }
            code.op("20d8")
        else:
            code.op(rng.choice(STACK))
    return code


def control_case(rng):
    budget = rng.choice([1, 2, 3, 4, 6, 8, 12, 16, 24, 48])
    code = block(rng, 0, budget, [rng.choice([16, 64, 256])])
    stack = [int_item(rng.randint(-3, 20)) for _ in range(rng.randint(0, 6))]
    return code.cell(), stack, None


GENERATORS = {"bigint": bigint_case, "celldag": celldag_case, "control": control_case}


def regression_contexts():
    """Authored contexts around the divergences the campaigns found, with siblings.

    Division family: every mode nibble of every division prefix, plain and
    quiet, on operands whose quotient overflows while the remainder fits and
    on operands where both fit. Left shifts of zero and small values around
    the five-word native limit. Bit jumps: every operand depth and type order.
    """
    big = (1 << 256) - 1
    rows = []

    def add(name, version, code, stack):
        rows.append(
            (
                name,
                {
                    "code": boc(code.cell()),
                    "global_version": version,
                    "gas": {"limit": 1_000_000, "max": 1_000_000},
                    "stack": stack,
                },
            )
        )

    # (prefix, operands when the quotient overflows, operands when it fits, immediate)
    families = [
        ("a90", [-(1 << 256), -1], [big, 7], None),
        ("a92", [-(1 << 256), 0], [big, 9], None),
        ("a93", [-(1 << 256)], [big], "00"),
        ("a98", [big, big, 3], [big, 5, big], None),
        ("a9a", [big, big, 1], [big, big, 256], None),
        ("a9b", [big, big], [big, 5], "00"),
        ("a9b", [big, big], [big, big], "ff"),
        ("a9c", [1 << 255, 3, 256], [5, big, 3], None),
        ("a9d", [1 << 255, 3], [5, big], "ff"),
        ("a9d", [big, 1], [5, big], "00"),
    ]
    for version in (16, 17):
        for quiet in ("", "b7"):
            for prefix, overflow, fits, imm in families:
                for nibble in range(16):
                    for label, operands in (("overflow", overflow), ("fits", fits)):
                        code = Code()
                        code.op(quiet + prefix + format(nibble, "x") + (imm or ""))
                        name = f"div-v{version}-{quiet or 'p'}{prefix}{nibble:x}{imm or ''}-{label}"
                        add(name, version, code, [int_item(v) for v in operands])
        for quiet in ("", "b7"):
            for x in (0, 1, -1, 3, None):
                for shift in (0, 255, 256, 257, 259, 260, 261, 300, 1023, 1024, -1):
                    code = Code()
                    code.op(quiet + "ac")
                    item = {"type": "nan"} if x is None else int_item(x)
                    add(
                        f"lshift-v{version}-{quiet or 'p'}-{x}-{shift}",
                        version,
                        code,
                        [item, int_item(shift)],
                    )
                code = Code()
                code.op(quiet + "aaff")
                add(
                    f"lshift-imm-v{version}-{quiet or 'p'}-{x}-256",
                    version,
                    code,
                    [{"type": "nan"} if x is None else int_item(x)],
                )
        for opcode in range(0xE380, 0xE3C0, 7):
            for label, setup, stack in (
                ("empty", "", []),
                ("int", "", [int_item(5)]),
                ("nan", "", [{"type": "nan"}]),
                ("cont", "90", []),
                ("int-cont", "90", [int_item(5)]),
                ("int-cont-taken", "90", [int_item(-1)]),
                ("nan-cont", "90", [{"type": "nan"}]),
                ("cont-cont", "9090", []),
                ("null-cont", "90", [{"type": "null"}]),
            ):
                code = Code()
                code.op(setup + format(opcode, "04x"))
                add(f"bitjmp-v{version}-{opcode:04x}-{label}", version, code, stack)
        for opcode in range(0xE3C0, 0xE400, 9):
            for label, stack in (
                ("empty", []),
                ("int", [int_item(6)]),
                ("nan", [{"type": "nan"}]),
                ("null", [{"type": "null"}]),
            ):
                code = Code()
                code.op(format(opcode, "04x"), [Cell(hexbits("70"))])
                add(f"bitjmpref-v{version}-{opcode:04x}-{label}", version, code, stack)
    return rows


def case_rng(family, seed, index):
    digest = hashlib.sha256(
        f"{GENERATOR_VERSION}/{family}/{seed}/{index}".encode()
    ).digest()
    return random.Random(int.from_bytes(digest[:16], "big"))


def context(family, seed, index):
    rng = case_rng(family, seed, index)
    code, stack, data = GENERATORS[family](rng)
    limit = rng.choices([0, 50, 500, 5_000, 50_000, 1_000_000], [1, 4, 10, 25, 35, 25])[
        0
    ]
    ctx = {
        "code": boc(code),
        "global_version": rng.choice([16, 17]),
        "gas": {"limit": limit, "max": limit},
        "stack": stack,
    }
    if data is not None:
        ctx["data"] = data
    return ctx


def run_cli(cli, contexts, jobs):
    chunks = [contexts[i::jobs] for i in range(jobs)]

    def one(chunk):
        wire = "".join(json.dumps(c, separators=(",", ":")) + "\n" for c in chunk)
        out = subprocess.run(
            [cli, "vm"], input=wire, capture_output=True, text=True, check=True
        )
        effects = [json.loads(line) for line in out.stdout.splitlines()]
        if len(effects) != len(chunk):
            raise SystemExit(
                f"{cli} returned {len(effects)} effects for {len(chunk)} contexts"
            )
        return effects

    with ThreadPoolExecutor(jobs) as pool:
        parts = list(pool.map(one, chunks))
    result = [None] * len(contexts)
    for j, part in enumerate(parts):
        for k, effect in enumerate(part):
            result[j + k * jobs] = effect
    return result


def agree(a, b):
    if "harness_error" in a or "harness_error" in b:
        return "harness_error" in a and "harness_error" in b
    return a == b


def fixture_row(fixture_id, family, source, ctx, effect):
    revision = (ROOT / "ci/conformance/VECTOR_REFERENCE").read_text().strip()
    return {
        "context": ctx,
        "effects": effect,
        "metadata": {
            "family": family,
            "fixture_id": fixture_id,
            "harness": "vm",
            "harness_version": 1,
            "reference_commit": revision,
            "source": source,
        },
    }


def freeze_regressions(parser, args, reference):
    if args.out.exists():
        parser.error("output must be new")
    named = regression_contexts()
    for path in args.mismatches:
        for line in path.read_text().splitlines():
            m = json.loads(line)
            named.append(
                (f"found-{m['family']}-s{m['seed']}-{m['index']}", m["context"])
            )
    contexts = [ctx for _, ctx in named]
    ref = run_cli(reference, contexts, 8)
    if any("harness_error" in e for e in ref):
        raise SystemExit("the reference refused an authored context")
    rows = [
        fixture_row(name, "vm-differential-regressions", "authored", ctx, effect)
        for (name, ctx), effect in zip(named, ref, strict=True)
    ]
    args.out.write_text(
        "".join(
            json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows
        )
    )
    if args.target_cli is not None:
        target = run_cli(str(args.target_cli.resolve()), contexts, 8)
        differ = [
            name
            for (name, _), a, b in zip(named, ref, target, strict=True)
            if not agree(a, b)
        ]
        print(
            json.dumps(
                {
                    "rows": len(rows),
                    "target_mismatches": len(differ),
                    "first": differ[:20],
                }
            )
        )
    else:
        print(json.dumps({"rows": len(rows)}))


def check_reference(parser, cli):
    revision = (ROOT / "ci/conformance/VECTOR_REFERENCE").read_text().strip()
    info = json.loads(subprocess.check_output([cli, "--info"], text=True))
    if info.get("reference_commit") != revision or info.get("dirty") is not False:
        parser.error(f"requires the clean {revision} native reference CLI")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "freeze"):
        p = sub.add_parser(name)
        p.add_argument("--reference-cli", type=Path, required=True)
        p.add_argument("--family", choices=FAMILIES, action="append", required=True)
        p.add_argument("--seed", type=int, required=True)
        p.add_argument("--start", type=int, default=0)
        p.add_argument("--cases", type=int, required=True)
        p.add_argument("--jobs", type=int, default=16)
        p.add_argument("--out", type=Path, required=True)
        if name == "run":
            p.add_argument("--target-cli", type=Path, required=True)
    p = sub.add_parser("regressions")
    p.add_argument("--reference-cli", type=Path, required=True)
    p.add_argument("--target-cli", type=Path)
    p.add_argument(
        "--mismatches",
        type=Path,
        action="append",
        default=[],
        help="a run's mismatch file; its contexts are kept verbatim",
    )
    p.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    reference = str(args.reference_cli.resolve())
    check_reference(parser, reference)
    if args.command == "regressions":
        return freeze_regressions(parser, args, reference)
    if args.out.exists():
        parser.error("output must be new")
    args.out.mkdir(parents=True)
    summary = {
        "generator_version": GENERATOR_VERSION,
        "seed": args.seed,
        "start": args.start,
        "families": {},
    }
    failed = False
    rows = []
    for family in args.family:
        indices = range(args.start, args.start + args.cases)
        contexts = [context(family, args.seed, i) for i in indices]
        ref = run_cli(reference, contexts, args.jobs)
        if args.command == "freeze":
            for i, ctx, effect in zip(indices, contexts, ref, strict=True):
                if "harness_error" in effect:
                    continue
                rows.append(
                    fixture_row(
                        f"{family}-s{args.seed}-{i}",
                        "vm-differential-fuzz",
                        "fuzz",
                        ctx,
                        effect,
                    )
                )
            continue
        target = run_cli(str(args.target_cli.resolve()), contexts, args.jobs)
        stats = Counter()
        exits = Counter()
        mismatches = []
        for i, ctx, a, b in zip(indices, contexts, ref, target, strict=True):
            if "harness_error" in a and "harness_error" in b:
                stats["both_refused"] += 1
            elif agree(a, b):
                stats["equal"] += 1
                exits[str(a["exit_code"])] += 1
            else:
                stats["mismatched"] += 1
                mismatches.append(
                    {
                        "family": family,
                        "seed": args.seed,
                        "index": i,
                        "context": ctx,
                        "reference": a,
                        "target": b,
                    }
                )
        summary["families"][family] = {
            "cases": len(contexts),
            **stats,
            "reference_exit_codes": dict(exits.most_common()),
        }
        if mismatches:
            failed = True
            with open(args.out / f"{family}-mismatches.jsonl", "w") as f:
                f.writelines(json.dumps(m, sort_keys=True) + "\n" for m in mismatches)
    if args.command == "freeze":
        with open(args.out / "fixture.jsonl", "w") as f:
            f.writelines(
                json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
                for row in rows
            )
        print(json.dumps({"rows": len(rows)}))
        return
    (args.out / "summary.json").write_text(
        json.dumps(summary, indent=1, sort_keys=True) + "\n"
    )
    print(json.dumps(summary, sort_keys=True))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
