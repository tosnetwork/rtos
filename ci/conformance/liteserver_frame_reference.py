#!/usr/bin/env python3
"""Answer lite-server query frames with the pinned native engine's parse path
and write the frame-error fixture the Rust lite-server tests replay.

The frames cover every query function of the reference schema whole and cut
at each field start and the byte after it, trailing bytes, negative natural
numbers, a bad boolean, vector lengths beyond the frame, string lengths, wait
prefixes, the envelope objects read as functions, and malformed envelopes.
The probe (`liteserver_frame_reference.cpp`) reads each frame with the calls
the native manager and query actor make and prints the answer they give.

Usage: liteserver_frame_reference.py --cpp-build BUILD --out NEW_DIR
         [--fixture rtos/src/tests/data/liteserver-frame-errors.tsv]
The build must be a Ninja build of a clean checkout at VECTOR_REFERENCE with
its lite-client target built; the probe links that target's libraries.
"""

import argparse
import hashlib
import json
import shlex
import struct
import subprocess
import sys
from pathlib import Path


def i32(value):
    return struct.pack("<i", value)


def u32(value):
    return struct.pack("<I", value & 0xFFFFFFFF)


def i64(value):
    return struct.pack("<q", value)


def tl_bytes(data):
    if len(data) < 254:
        out = bytes([len(data)]) + data
    else:
        out = b"\xfe" + len(data).to_bytes(3, "little") + data
    return out + b"\x00" * ((-len(out)) % 4)


QUERY, QUERY_PREFIX, WAIT = 0x798C06DF, 0x72D3E686, 0xBAEAB892
BOOL_TRUE, BOOL_FALSE = 0x997275B5, 0xBC799737
BLOCK_ID = i32(-1) + i64(-(2**63)) + i32(7)
BLOCK_ID_EXT = BLOCK_ID + b"\x11" * 32 + b"\x22" * 32
ACCOUNT_ID = i32(-1) + b"\x33" * 32
TRANSACTION_ID3 = b"\x44" * 32 + i64(9)


def mode(bits):
    return ("mode", bits)


# Each function as a list of parts; ("mode", bits) is the mode word, ("nat",
# value) another natural number, ("if", bits, bytes) a conditional field.
FUNCTIONS = {
    "getMasterchainInfo": (0x89B5E62E, []),
    "getMasterchainInfoExt": (0x70A671DF, [mode(0)]),
    "getTime": (0x16AD5A34, []),
    "getVersion": (0x232B940B, []),
    "getBlock": (0xE6C614DC, [BLOCK_ID_EXT]),
    "getState": (0x4B3F7D2F, [BLOCK_ID_EXT]),
    "getBlockHeader": (0xB198F8D1, [BLOCK_ID_EXT, mode(0)]),
    "sendMessage": (0x690AD482, [tl_bytes(b"\x55" * 5)]),
    "getAccountState": (0xC6399FE0, [BLOCK_ID_EXT, ACCOUNT_ID]),
    "getAccountStatePrunned": (0xF7D914C2, [BLOCK_ID_EXT, ACCOUNT_ID]),
    "runSmcMethod": (
        0x5E5F4CD8,
        [mode(0), BLOCK_ID_EXT, ACCOUNT_ID, i64(85143), tl_bytes(b"\x66" * 3)],
    ),
    "getShardInfo": (0xB742493B, [BLOCK_ID_EXT, i32(0), i64(-(2**63)), u32(BOOL_TRUE)]),
    "getAllShardsInfo": (0x0BEB1110, [BLOCK_ID_EXT]),
    "getOneTransaction": (0x53B475CF, [BLOCK_ID_EXT, ACCOUNT_ID, i64(5)]),
    "getTransactions": (0x1C40E7A1, [("nat", 3), ACCOUNT_ID, i64(5), b"\x77" * 32]),
    "lookupBlock": (
        0x2DD17474,
        [mode(6), BLOCK_ID, ("if", 2, i64(5)), ("if", 4, i32(6))],
    ),
    "lookupBlockWithProof": (
        0x1761EAD7,
        [mode(6), BLOCK_ID, BLOCK_ID_EXT, ("if", 2, i64(5)), ("if", 4, i32(6))],
    ),
    "listBlockTransactions": (
        0xC39175F1,
        [BLOCK_ID_EXT, mode(0xE0), ("nat", 4), ("if", 128, TRANSACTION_ID3)],
    ),
    "listBlockTransactionsExt": (
        0xD191A5EC,
        [BLOCK_ID_EXT, mode(0xE0), ("nat", 4), ("if", 128, TRANSACTION_ID3)],
    ),
    "getBlockProof": (0xCF763830, [mode(1), BLOCK_ID_EXT, ("if", 1, BLOCK_ID_EXT)]),
    "getConfigAll": (0x604A752E, [mode(0), BLOCK_ID_EXT]),
    "getConfigParams": (
        0x231F41E2,
        [mode(0), BLOCK_ID_EXT, ("vec", 4, [i32(1), i32(34)])],
    ),
    "getValidatorStats": (
        0x091A58BC,
        [mode(5), BLOCK_ID_EXT, i32(10), ("if", 1, b"\x88" * 32), ("if", 4, i32(3))],
    ),
    "getLibraries": (0xD122B662, [("vec", 32, [b"\x99" * 32])]),
    "getLibrariesWithProof": (
        0x5709E9C6,
        [BLOCK_ID_EXT, mode(0), ("vec", 32, [b"\x99" * 32])],
    ),
    "getShardBlockProof": (0x29D17206, [BLOCK_ID_EXT]),
    "getOutMsgQueueSizes": (
        0x7BC19C36,
        [mode(1), ("if", 1, i32(0)), ("if", 1, i64(-(2**63)))],
    ),
    "getBlockOutMsgQueueSize": (0xBEE95A10, [mode(1), BLOCK_ID_EXT]),
    "getDispatchQueueInfo": (
        0x0A2F13FB,
        [mode(3), BLOCK_ID_EXT, ("if", 2, b"\xaa" * 32), i32(10)],
    ),
    "getDispatchQueueMessages": (
        0x138DFD9E,
        [mode(7), BLOCK_ID_EXT, b"\xbb" * 32, i64(5), i32(10)],
    ),
    "nonfinal.getValidatorGroups": (
        0xA59915E3,
        [mode(1), ("if", 1, i32(0)), ("if", 1, i64(-(2**63)))],
    ),
    "nonfinal.getCandidate": (0x300794DE, [BLOCK_ID_EXT, b"\xcc" * 32, b"\xdd" * 32]),
    "nonfinal.getPendingShardBlocks": (
        0x5A8EE82C,
        [mode(1), ("if", 1, i32(0)), ("if", 1, i64(-(2**63)))],
    ),
    "getNodeBuildRecords": (0xEAC2EAAD, []),
}


def encode(constructor, parts, bits=None, negative=None, bad_vector=False):
    """The function's bytes; `bits` overrides the mode word, `negative` makes
    that natural-number part (by index) negative."""
    out = u32(constructor)
    current = 0
    for index, part in enumerate(parts):
        if isinstance(part, bytes):
            out += part
            continue
        kind = part[0]
        if kind in ("mode", "nat"):
            value = part[1] if not (kind == "mode" and bits is not None) else bits
            if negative == index:
                value = -1 - value
            if kind == "mode":
                current = value
            out += i32(value)
        elif kind == "if":
            if current & part[1]:
                out += part[2]
        elif kind == "vec":
            count = len(part[2])
            out += u32(0x7FFFFFFF if bad_vector else count) + b"".join(part[2])
    return out


def nat_indexes(parts):
    return [
        i
        for i, p in enumerate(parts)
        if isinstance(p, tuple) and p[0] in ("mode", "nat")
    ]


def envelope(function):
    return u32(QUERY) + tl_bytes(function)


def cases():
    yield "short-0", b""
    for length in range(1, 4):
        yield f"short-{length}", u32(0x16AD5A34)[:length]
    yield "unknown-constructor", u32(0xDEADBEEF)
    yield "object-constructor", u32(0xA50D25C9)
    yield "error-constructor", u32(0xBBA9E148)
    for name, (constructor, parts) in FUNCTIONS.items():
        modes = [None]
        if any(isinstance(p, tuple) and p[0] == "mode" for p in parts):
            modes = [0, 0x7FFFFFFF]
        for bits in modes:
            label = name if bits is None else f"{name}/mode={bits:#x}"
            whole = encode(constructor, parts, bits=bits)
            yield f"{label}/whole", whole
            if bits is None or bits == 0x7FFFFFFF:
                # Every field start and the byte after it, and the last byte.
                for length in range(4, len(whole)):
                    if length % 4 in (0, 1) or length == len(whole) - 1:
                        yield (
                            f"{label}/cut-{length}",
                            whole[:length],
                            (f"{label}/whole", length),
                        )
            yield f"{label}/trailing-1", whole + b"\x00"
            yield f"{label}/trailing-4", whole + b"\x00" * 4
            yield f"{label}/wait", u32(WAIT) + i32(0) + i32(0) + whole
        for index in nat_indexes(parts):
            yield f"{name}/negative-{index}", encode(constructor, parts, negative=index)
        if any(isinstance(p, tuple) and p[0] == "vec" for p in parts):
            yield f"{name}/vector-length", encode(constructor, parts, bad_vector=True)
    getshard = FUNCTIONS["getShardInfo"]
    parts = list(getshard[1])
    parts[-1] = u32(0x12345678)
    yield "getShardInfo/bool-expected", encode(getshard[0], parts)
    parts[-1] = u32(BOOL_FALSE)
    yield "getShardInfo/bool-false", encode(getshard[0], parts)
    for label, length in (("254", b"\xfe\xff\xff\x00"), ("255", b"\xff" + b"\x00" * 7)):
        yield f"sendMessage/bytes-length-{label}", u32(0x690AD482) + length
    get_time = u32(0x16AD5A34)
    yield "wait/get-time", u32(WAIT) + i32(1) + i32(100) + get_time
    yield "wait/negative-seqno", u32(WAIT) + i32(-1) + i32(100) + get_time
    for length in range(4, 12):
        yield f"wait/cut-{length}", (u32(WAIT) + i32(0) + i32(0))[:length]
        yield (
            f"wait/cut-{length}-query",
            (u32(WAIT) + i32(0) + i32(0))[:length] + get_time,
        )
    yield "wait/only", u32(WAIT) + i32(0) + i32(0)
    yield "wait/short-2", u32(WAIT) + i32(0) + i32(0) + b"\x01\x02"
    yield (
        "wait/twice",
        u32(WAIT) + i32(0) + i32(0) + u32(WAIT) + i32(0) + i32(0) + get_time,
    )
    yield "envelope-as-function", envelope(get_time)
    yield "envelope-as-function/short", envelope(b"\x01")
    yield "query-prefix-as-function", u32(QUERY_PREFIX)
    yield "query-prefix-then-query", u32(QUERY_PREFIX) + get_time
    yield (
        "query-prefix-then-wait",
        u32(QUERY_PREFIX) + u32(WAIT) + i32(0) + i32(0) + get_time,
    )


def frames():
    for name, function, *cut in cases():
        yield name, envelope(function), cut[0] if cut else None
    get_time = u32(0x16AD5A34)
    whole = envelope(get_time)
    yield "outer/constructor-only", u32(QUERY), None
    yield "outer/bytes-cut", u32(QUERY) + bytes([8]) + b"\x01\x02\x03", None
    yield "outer/trailing-4", whole + b"\x00" * 4, None
    yield "outer/trailing-1", whole + b"\x00", None
    yield "outer/long-length", u32(QUERY) + b"\xfe\x04\x00\x00" + get_time, None
    for length in range(5, len(whole)):
        yield f"outer/cut-{length}", whole[:length], None


def check_reference(build):
    """The native checkout behind `build`: clean and at VECTOR_REFERENCE."""
    cache = (build / "CMakeCache.txt").read_text()
    source_root = Path(
        next(
            line.split("=", 1)[1]
            for line in cache.splitlines()
            if line.startswith("CMAKE_HOME_DIRECTORY:INTERNAL=")
        )
    )
    revision = subprocess.check_output(
        ["git", "-C", str(source_root), "rev-parse", "HEAD"], text=True
    ).strip()
    pin = (Path(__file__).resolve().parent / "VECTOR_REFERENCE").read_text().strip()
    if revision != pin:
        raise SystemExit("native source revision differs from VECTOR_REFERENCE")
    if subprocess.check_output(
        ["git", "-C", str(source_root), "status", "--porcelain"], text=True
    ).strip():
        raise SystemExit("native source checkout is not clean")
    return source_root, revision


def build_probe(build, out, source, log):
    """Compile and link `source` with the native lite-client's flags and libraries."""
    commands = subprocess.check_output(
        ["ninja", "-C", str(build), "-t", "commands", "lite-client"], text=True
    ).splitlines()
    compile_args = shlex.split(
        next(
            line for line in commands if "lite-client.cpp.o" in line and " -c " in line
        )
    )
    compiler = (
        compile_args[1]
        if Path(compile_args[0]).name in {"ccache", "sccache"}
        else compile_args[0]
    )
    flags = [arg for arg in compile_args if arg.startswith(("-I", "-D", "-std="))]
    compile_command = [
        compiler,
        *flags,
        "-O1",
        "-c",
        str(source),
        "-o",
        str(out / "probe.o"),
    ]
    subprocess.run(
        compile_command, cwd=build, stdout=log, stderr=subprocess.STDOUT, check=True
    )
    link_args = shlex.split(
        next(line for line in commands if " -o lite-client/lite-client " in line)
    )
    libraries = [
        arg for arg in link_args if arg.endswith((".a", ".so")) or arg.startswith("-l")
    ]
    missing = [
        lib
        for lib in libraries
        if not lib.startswith("-l") and not (build / lib).exists()
    ]
    if missing:
        raise SystemExit(f"build the native lite-client first; missing {missing[:3]}")
    link_command = [
        compiler,
        str(out / "probe.o"),
        "-o",
        str(out / "probe"),
        "-Wl,--start-group",
        *libraries,
        "-Wl,--end-group",
        "-lpthread",
        "-ldl",
    ]
    subprocess.run(
        link_command, cwd=build, stdout=log, stderr=subprocess.STDOUT, check=True
    )
    return compile_command, link_command


def outcome(kind, payload):
    if kind == "query":
        return "query"
    answer = bytes.fromhex(payload)
    constructor, code = struct.unpack("<Ii", answer[:8])
    if constructor != 0xBBA9E148:
        sys.exit(f"native answer is not liteServer.error: {payload}")
    length = answer[8]
    if length >= 254:
        sys.exit("native error message too long for this fixture")
    return f"{code}\t{answer[9 : 9 + length].decode()}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpp-build", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--fixture", type=Path)
    args = parser.parse_args()
    build = args.cpp_build.resolve()
    out = args.out.resolve()
    source = Path(__file__).with_suffix(".cpp").resolve()
    source_root, revision = check_reference(build)
    out.mkdir(parents=True, exist_ok=False)
    rows = list(frames())
    names = [name for name, _, _ in rows]
    if len(set(names)) != len(names):
        raise SystemExit("duplicate case names")
    cases = "".join(f"{name}\t{frame.hex()}\n" for name, frame, _ in rows)
    (out / "cases.tsv").write_text(cases)
    with (out / "build.log").open("w") as log:
        compile_command, link_command = build_probe(build, out, source, log)
    native = subprocess.run(
        [str(out / "probe")], input=cases, capture_output=True, text=True, check=True
    ).stdout
    (out / "native.tsv").write_text(native)
    answers = [line.split("\t") for line in native.splitlines()]
    if [answer[0] for answer in answers] != names:
        raise SystemExit("native answers do not follow the cases")
    lines = [
        f"# Generated by ci/conformance/liteserver_frame_reference.py from TOS {revision}.",
        "# name, frame (hex, or cut:<whole case>:<function length>), native wait prefix,",
        "# native outcome (query, or liteServer.error code and message).",
    ]
    for (name, frame, cut), answer in zip(rows, answers):
        wait, kind, payload = answer[1], answer[2], answer[3]
        shown = f"cut:{cut[0]}:{cut[1]}" if cut else frame.hex()
        lines.append(f"{name}\t{shown}\t{wait}\t{outcome(kind, payload)}")
    fixture = "\n".join(lines) + "\n"
    (out / "liteserver-frame-errors.tsv").write_text(fixture)
    if args.fixture:
        args.fixture.write_text(fixture)
    receipt = {
        "reference_commit": revision,
        "native_source": str(source_root),
        "native_build": str(build),
        "cases": len(rows),
        "cases_sha256": hashlib.sha256(cases.encode()).hexdigest(),
        "fixture_sha256": hashlib.sha256(fixture.encode()).hexdigest(),
        "runner_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "probe_source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "probe_binary_sha256": hashlib.sha256((out / "probe").read_bytes()).hexdigest(),
        "compile_command": compile_command,
        "link_command": link_command,
    }
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"{len(rows)} frames answered; fixture {receipt['fixture_sha256']}")


if __name__ == "__main__":
    main()
