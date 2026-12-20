#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
"""Compare every lite-server method of a Rust node with a native one, wire byte for wire byte.

Both servers must follow the same chain: the native side is an existing local
node, the Rust side a node synced from it. The driver pins a masterchain block
both have applied and the workchain block it names, then sends each lite_api
function of the reference schema, with the same bytes, to both servers through
`lite_wire` (rtos/examples/lite_wire.rs), which returns the answer bytes
unchanged. It never trusts one side to decode the other: the query bytes come
from the reference schema (tl/generate/scheme/lite_api.tl of a checkout at the
pin) and the answers are compared as bytes.

Every case has an expectation class:

- `exact`: the answers must be byte-identical (pinned-block reads, refusals);
- `error`: both must answer liteServer.error with the same code and message;
- `shape`: the answers depend on each server's own head or clock, so only the
  constructor and the head-independent fields are compared.

The cases cover every function the Rust lite server serves, at the pinned
masterchain and workchain blocks and in each mode that changes the answer's
layout, plus the error paths: an unknown block, a truncated and a padded
query, an invalid shard, a function the server does not serve, a constructor
that is not a lite function, an expired and an unreachable
waitMasterchainSeqno prefix. Every query and both answers go to
`<out>/cases.jsonl`, the verdicts to `<out>/summary.json`.
"""

import argparse
import base64
import hashlib
import json
import struct
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "conformance"))
import tl_domain_matrix as tlm

ROOT_SHARD = -(1 << 63)
ELECTOR = bytes.fromhex("33" * 32)
CONFIG = bytes.fromhex("55" * 32)
# One cell, 24 zero bits: the VmStack of depth 0. Header: magic, ref size 1,
# offset size 1, 1 cell, 1 root, 0 absent, 5 data bytes, root 0; then the
# cell: no refs, 3 full data bytes.
EMPTY_STACK_BOC = bytes.fromhex("b5ee9c72010101010005000006000000")
LITE_ERROR = 0xBBA9E148


class Codec:
    """Schema-driven TL encoder and decoder for the lite_api reference schema."""

    def __init__(self, text):
        self.schema = tlm.Schema("lite_api", text)
        self.by_id = {e["id"]: e for e in self.schema.by_name.values()}

    def encode(self, cname, values=None, boxed=True):
        entry = self.schema.by_name[cname]
        values = dict(values or {})
        out = struct.pack("<I", entry["id"]) if boxed else b""
        flags = {}
        for name, ftype in entry["fields"]:
            cond = ftype.partition("?")
            if cond[1] and name in values:
                field, _, bit = cond[0].partition(".")
                flags[field] = flags.get(field, 0) | (1 << int(bit))
        present = {}
        for name, ftype in entry["fields"]:
            if ftype == "#":
                present[name] = values.get(name, 0) | flags.get(name, 0)
                out += struct.pack("<I", present[name])
                continue
            head, sep, rest = ftype.partition("?")
            if sep:
                field, _, bit = head.partition(".")
                if not present.get(field, 0) >> int(bit) & 1:
                    continue
                ftype = rest
            if ftype == "true":
                continue
            out += self.value(ftype, values[name])
        return out

    def value(self, ftype, value):
        if ftype == "int":
            return struct.pack("<i", value)
        if ftype == "long":
            return struct.pack("<q", value)
        if ftype == "int256":
            if len(value) != 32:
                raise ValueError("int256 needs 32 bytes")
            return bytes(value)
        if ftype in ("bytes", "string"):
            data = bytes(value)
            if len(data) < 254:
                out = bytes([len(data)]) + data
            else:
                out = b"\xfe" + struct.pack("<I", len(data))[:3] + data
            return out + b"\0" * (-len(out) % 4)
        if ftype == "Bool":
            return struct.pack("<I", 0x997275B5 if value else 0xBC799737)
        if ftype == "true":
            return b""
        if ftype.startswith("vector "):
            inner = ftype[len("vector ") :]
            return struct.pack("<I", len(value)) + b"".join(
                self.value(inner, v) for v in value
            )
        if ftype in self.schema.by_name:
            return self.encode(ftype, value, boxed=False)
        raise ValueError(f"cannot encode {ftype}")

    def decode(self, data):
        """(constructor name, fields) of a boxed object; bytes fields stay bytes."""
        reader = Reader(data)
        result = self.read_boxed(reader)
        if reader.pos != len(data):
            raise ValueError("trailing bytes in answer")
        return result

    def read_boxed(self, reader):
        cid = reader.u32()
        entry = self.by_id.get(cid)
        if entry is None:
            raise ValueError(f"unknown answer constructor {cid:08x}")
        return {"_": entry["name"], **self.read_fields(entry, reader)}

    def read_fields(self, entry, reader):
        out = {}
        for name, ftype in entry["fields"]:
            head, sep, rest = ftype.partition("?")
            if sep:
                field, _, bit = head.partition(".")
                if not out.get(field, 0) >> int(bit) & 1:
                    continue
                ftype = rest
            out[name] = self.read(ftype, reader)
        return out

    def read(self, ftype, reader):
        if ftype in ("int", "#"):
            return reader.i32() if ftype == "int" else reader.u32()
        if ftype == "long":
            return struct.unpack("<q", reader.take(8))[0]
        if ftype == "double":
            return struct.unpack("<d", reader.take(8))[0]
        if ftype == "int256":
            return reader.take(32)
        if ftype in ("bytes", "string"):
            return reader.tl_bytes()
        if ftype == "Bool":
            return reader.u32() == 0x997275B5
        if ftype == "true":
            return True
        if ftype.startswith("vector "):
            inner = ftype[len("vector ") :]
            return [self.read(inner, reader) for _ in range(reader.u32())]
        if ftype in self.schema.by_name:
            return self.read_fields(self.schema.by_name[ftype], reader)
        if ftype in self.schema.by_type:
            return self.read_boxed(reader)
        raise ValueError(f"cannot decode {ftype}")


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, n):
        if self.pos + n > len(self.data):
            raise ValueError("truncated answer")
        chunk = self.data[self.pos : self.pos + n]
        self.pos += n
        return chunk

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def i32(self):
        return struct.unpack("<i", self.take(4))[0]

    def tl_bytes(self):
        first = self.take(1)[0]
        if first < 254:
            data = self.take(first)
            self.take(-(first + 1) % 4)
        else:
            size = struct.unpack("<I", self.take(3) + b"\0")[0]
            data = self.take(size)
            self.take(-(size + 4) % 4)
        return data


class Wire:
    """One lite_wire process; each call sends the same bytes to one server."""

    def __init__(self, program):
        self.process = subprocess.Popen(
            [str(program)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )

    def ask(self, server, data):
        line = json.dumps({"server": server[0], "key": server[1], "query": data.hex()})
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        reply = json.loads(self.process.stdout.readline())
        if "answer" in reply:
            return bytes.fromhex(reply["answer"]), reply.get("ms")
        raise RuntimeError(f"{server[0]}: {reply}")

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=30)


def block_ext(fields):
    return {
        k: fields[k] for k in ("workchain", "shard", "seqno", "root_hash", "file_hash")
    }


def method_id(name):
    """The get-method id of a name: CRC-16/XMODEM with bit 16 set."""
    crc = 0
    for byte in name.encode():
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else crc << 1
            crc &= 0xFFFF
    return crc | 0x10000


def error_of(codec, answer):
    if len(answer) >= 4 and struct.unpack("<I", answer[:4])[0] == LITE_ERROR:
        decoded = codec.decode(answer)
        return decoded["code"], decoded["message"].decode(errors="replace")
    return None


def shape(codec, answer, ignore):
    try:
        decoded = codec.decode(answer)
    except ValueError as error:
        return {"undecodable": str(error)}

    def strip(value):
        if isinstance(value, dict):
            return {k: strip(v) for k, v in value.items() if k not in ignore}
        if isinstance(value, list):
            return [strip(v) for v in value]
        if isinstance(value, bytes):
            return value.hex()
        return value

    return strip(decoded)


def build_cases(codec, mc, wc, mc_tx, wc_tx, wc_account, head):
    enc = codec.encode
    cases = []

    def case(name, query, expect="exact", ignore=()):
        cases.append(
            {"name": name, "query": query, "expect": expect, "ignore": list(ignore)}
        )

    acc = lambda wcid, addr: {"workchain": wcid, "id": addr}
    case(
        "getMasterchainInfo",
        enc("liteServer.getMasterchainInfo"),
        "shape",
        ("last", "state_root_hash"),
    )
    case(
        "getMasterchainInfoExt",
        enc("liteServer.getMasterchainInfoExt", {"mode": 0}),
        "shape",
        ("last", "state_root_hash", "last_utime", "now", "version", "capabilities"),
    )
    case("getTime", enc("liteServer.getTime"), "shape", ("now",))
    case("getVersion", enc("liteServer.getVersion"), "shape", ("now",))
    for label, blk in (("mc", mc), ("wc", wc)):
        case(f"getBlock/{label}", enc("liteServer.getBlock", {"id": blk}))
        for mode in (0, 1, 0x7F):
            case(
                f"getBlockHeader/{label}/mode{mode}",
                enc("liteServer.getBlockHeader", {"id": blk, "mode": mode}),
            )
        case(
            f"getAllShardsInfo/{label}", enc("liteServer.getAllShardsInfo", {"id": blk})
        )
        for mode in (7, 7 | 0x20, 7 | 0x40, 7 | 0x60):
            case(
                f"listBlockTransactions/{label}/mode{mode}",
                enc(
                    "liteServer.listBlockTransactions",
                    {"id": blk, "mode": mode, "count": 4},
                ),
            )
            case(
                f"listBlockTransactionsExt/{label}/mode{mode}",
                enc(
                    "liteServer.listBlockTransactionsExt",
                    {"id": blk, "mode": mode, "count": 4},
                ),
            )
        case(
            f"getBlockOutMsgQueueSize/{label}/mode0",
            enc("liteServer.getBlockOutMsgQueueSize", {"id": blk, "mode": 0}),
        )
        case(
            f"getBlockOutMsgQueueSize/{label}/proof",
            enc(
                "liteServer.getBlockOutMsgQueueSize",
                {"id": blk, "mode": 0, "want_proof": True},
            ),
        )
        for mode, extra in ((0, {}), (1, {"want_proof": True})):
            case(
                f"getDispatchQueueInfo/{label}/mode{mode}",
                enc(
                    "liteServer.getDispatchQueueInfo",
                    {"id": blk, "mode": mode, "max_accounts": 8, **extra},
                ),
            )
        case(
            f"getDispatchQueueMessages/{label}",
            enc(
                "liteServer.getDispatchQueueMessages",
                {
                    "id": blk,
                    "mode": 0,
                    "addr": wc_account if label == "wc" else ELECTOR,
                    "after_lt": 0,
                    "max_messages": 8,
                },
            ),
        )
        case(f"getState/{label}", enc("liteServer.getState", {"id": blk}))
    case("getShardBlockProof/wc", enc("liteServer.getShardBlockProof", {"id": wc}))
    for exact in (True, False):
        case(
            f"getShardInfo/exact{int(exact)}",
            enc(
                "liteServer.getShardInfo",
                {"id": mc, "workchain": 0, "shard": ROOT_SHARD, "exact": exact},
            ),
        )
    for name, addr in (("elector", ELECTOR), ("config", CONFIG)):
        case(
            f"getAccountState/mc/{name}",
            enc("liteServer.getAccountState", {"id": mc, "account": acc(-1, addr)}),
        )
        case(
            f"getAccountStatePrunned/mc/{name}",
            enc(
                "liteServer.getAccountStatePrunned",
                {"id": mc, "account": acc(-1, addr)},
            ),
        )
    case(
        "getAccountState/wc/active",
        enc("liteServer.getAccountState", {"id": wc, "account": acc(0, wc_account)}),
    )
    case(
        "getAccountState/wc/absent",
        enc("liteServer.getAccountState", {"id": wc, "account": acc(0, bytes(32))}),
    )
    for mode in (0, 4, 0x1F):
        # Mode bit 3 returns the initial c7, whose random seed the reference
        # draws afresh for every run: that field cannot be equal between two
        # nodes, so it is left out here (the replay test compares the rest of
        # it with the seed zeroed on both sides).
        case(
            f"runSmcMethod/mode{mode}",
            enc(
                "liteServer.runSmcMethod",
                {
                    "mode": mode,
                    "id": mc,
                    "account": acc(-1, ELECTOR),
                    "method_id": method_id("active_election_id"),
                    "params": EMPTY_STACK_BOC,
                },
            ),
            *(("shape", ("init_c7",)) if mode & 8 else ()),
        )
    case(
        "runSmcMethod/unknown-method",
        enc(
            "liteServer.runSmcMethod",
            {
                "mode": 4,
                "id": mc,
                "account": acc(-1, ELECTOR),
                "method_id": 0x1FFFF,
                "params": EMPTY_STACK_BOC,
            },
        ),
    )
    for label, blk, tx in (("mc", mc, mc_tx), ("wc", wc, wc_tx)):
        if tx is None:
            continue
        account, lt, txhash = tx
        wcid = blk["workchain"]
        case(
            f"getOneTransaction/{label}",
            enc(
                "liteServer.getOneTransaction",
                {"id": blk, "account": acc(wcid, account), "lt": lt},
            ),
        )
        case(
            f"getOneTransaction/{label}/absent-lt",
            enc(
                "liteServer.getOneTransaction",
                {"id": blk, "account": acc(wcid, account), "lt": lt + 1},
            ),
        )
        case(
            f"getTransactions/{label}",
            enc(
                "liteServer.getTransactions",
                {"count": 3, "account": acc(wcid, account), "lt": lt, "hash": txhash},
            ),
        )
    short = lambda b: {k: b[k] for k in ("workchain", "shard", "seqno")}
    for label, blk in (("mc", mc), ("wc", wc)):
        case(
            f"lookupBlock/{label}/seqno",
            enc("liteServer.lookupBlock", {"mode": 1, "id": short(blk)}),
        )
    case(
        "lookupBlockWithProof/wc/seqno",
        enc(
            "liteServer.lookupBlockWithProof",
            {"mode": 1, "id": short(wc), "mc_block_id": mc},
        ),
    )
    case("getConfigAll/mode0", enc("liteServer.getConfigAll", {"mode": 0, "id": mc}))
    case(
        "getConfigParams/0-1-34",
        enc(
            "liteServer.getConfigParams",
            {"mode": 0, "id": mc, "param_list": [0, 1, 34]},
        ),
    )
    case(
        "getValidatorStats",
        enc("liteServer.getValidatorStats", {"mode": 0, "id": mc, "limit": 8}),
    )
    case(
        "getLibraries/absent",
        enc("liteServer.getLibraries", {"library_list": [bytes(32)]}),
    )
    case(
        "getLibrariesWithProof/absent",
        enc(
            "liteServer.getLibrariesWithProof",
            {"id": mc, "mode": 0, "library_list": [bytes(32)]},
        ),
    )
    case(
        "getOutMsgQueueSizes",
        enc("liteServer.getOutMsgQueueSizes", {"mode": 0}),
        "shape",
        ("seqno", "root_hash", "file_hash", "size", "ext_msg_queue_size_limit"),
    )
    previous = dict(mc, seqno=mc["seqno"] - 4)
    case(
        "getBlockProof/forward",
        enc(
            "liteServer.getBlockProof",
            {"mode": 1, "known_block": previous, "target_block": mc},
        ),
    )
    # Error paths.
    bogus = dict(mc, root_hash=bytes(32))
    case(
        "error/unknown-block",
        enc("liteServer.getBlockHeader", {"id": bogus, "mode": 0}),
        "error",
    )
    case(
        "error/future-lookup",
        enc(
            "liteServer.lookupBlock",
            {"mode": 1, "id": dict(short(mc), seqno=head + 100000)},
        ),
        "error",
    )
    # A zero shard is not refused: the reference reads it as a shard
    # ident and answers the shard the masterchain block names, so both
    # answers must be the same bytes.
    case(
        "error/invalid-shard",
        enc(
            "liteServer.getShardInfo",
            {"id": mc, "workchain": 0, "shard": 0, "exact": True},
        ),
    )
    full = enc("liteServer.getBlockHeader", {"id": mc, "mode": 0})
    case("error/truncated", full[:-1], "error")
    case("error/trailing", full + b"\0\0\0\0", "error")
    case("error/empty", b"", "error")
    case("error/not-a-lite-function", bytes.fromhex("c6b41348") + bytes(32), "error")
    case(
        "error/unserved-nonfinal",
        enc("liteServer.nonfinal.getPendingShardBlocks", {"mode": 0}),
        "error",
    )
    case(
        "error/send-garbage",
        enc("liteServer.sendMessage", {"body": b"\x01\x02\x03"}),
        "error",
    )
    wait = lambda seqno, ms: enc(
        "liteServer.waitMasterchainSeqno",
        {"seqno": seqno, "timeout_ms": ms},
    )
    case("wait/past+getBlockHeader", wait(mc["seqno"], 1000) + full)
    case("wait/unreachable", wait(head + 100000, 200) + full, "error")
    case("wait/without-query", wait(mc["seqno"], 1000), "error")
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--tos", type=Path, required=True, help="reference checkout at the pin"
    )
    parser.add_argument("--lite-wire", type=Path, required=True)
    parser.add_argument(
        "--cpp", required=True, help="native lite server ip:port:base64key"
    )
    parser.add_argument(
        "--rust", required=True, help="Rust lite server ip:port:base64key"
    )
    parser.add_argument(
        "--behind", type=int, default=8, help="pin this far below the Rust head"
    )
    parser.add_argument(
        "--out", type=Path, required=True, help="new evidence directory"
    )
    parser.add_argument(
        "--keep-differing",
        action="store_true",
        help="also write both full answers of every differing case under <out>/answers",
    )
    args = parser.parse_args()
    split = lambda text: (text.rsplit(":", 1)[0], text.rsplit(":", 1)[1])
    cpp, rust = split(args.cpp), split(args.rust)
    codec = Codec((args.tos / "tl/generate/scheme/lite_api.tl").read_text())
    args.out.mkdir(parents=True, exist_ok=False)
    wire = Wire(args.lite_wire)
    try:
        info = codec.decode(
            wire.ask(rust, codec.encode("liteServer.getMasterchainInfo"))[0]
        )
        head = codec.decode(
            wire.ask(cpp, codec.encode("liteServer.getMasterchainInfo"))[0]
        )

        def answer_field(query, field, required=True):
            # The native answer first; the Rust one only if the native server
            # cannot answer (the comparison below still reports that case).
            for server in (cpp, rust):
                decoded = codec.decode(wire.ask(server, query)[0])
                if field in decoded:
                    return decoded[field]
            if required:
                raise SystemExit(f"neither server answered {field}")
            return None

        def first_tx(blk):
            q = codec.encode(
                "liteServer.listBlockTransactions", {"id": blk, "mode": 7, "count": 1}
            )
            # A block neither server can list yet is skipped like an empty one.
            ids = answer_field(q, "ids", required=False)
            return (ids[0]["account"], ids[0]["lt"], ids[0]["hash"]) if ids else None

        # The newest masterchain block both servers have whose workchain
        # block has a transaction to query.
        # Blocks after the zerostate only; the first one with a masterchain
        # transaction is kept in case no workchain block has one.
        pin = None
        last = info["last"]["seqno"]
        for seqno in range(last - args.behind, max(last - args.behind - 64, 0), -1):
            q = codec.encode(
                "liteServer.lookupBlock",
                {
                    "mode": 1,
                    "id": {"workchain": -1, "shard": ROOT_SHARD, "seqno": seqno},
                },
            )
            ids = [
                codec.decode(wire.ask(server, q)[0]).get("id") for server in (cpp, rust)
            ]
            if ids[0] is None or ids[0] != ids[1]:
                raise SystemExit(f"the servers disagree on masterchain block {seqno}")
            mc = block_ext(ids[0])
            q = codec.encode(
                "liteServer.getShardInfo",
                {"id": mc, "workchain": 0, "shard": ROOT_SHARD, "exact": True},
            )
            wc = block_ext(answer_field(q, "shardblk"))
            mc_tx, wc_tx = first_tx(mc), first_tx(wc)
            if mc_tx and pin is None:
                pin = (mc, wc, mc_tx, wc_tx)
            if mc_tx and wc_tx:
                pin = (mc, wc, mc_tx, wc_tx)
                break
        if pin is None:
            raise SystemExit("no pinned masterchain block with a transaction")
        mc, wc, mc_tx, wc_tx = pin
        # An idle workchain has blocks without transactions; its transaction
        # cases are then left out and reported in the summary.
        wc_account = wc_tx[0] if wc_tx else bytes(32)
        cases = build_cases(
            codec, mc, wc, mc_tx, wc_tx, wc_account, head["last"]["seqno"]
        )
        results = []
        for case in cases:
            answers = {}
            for side, server in (("cpp", cpp), ("rust", rust)):
                try:
                    data, ms = wire.ask(server, case["query"])
                    answers[side] = {"bytes": data, "ms": ms}
                except RuntimeError as error:
                    answers[side] = {"transport": str(error)}
            verdict = judge(codec, case, answers)
            results.append({**verdict, "name": case["name"], "expect": case["expect"]})
            if args.keep_differing and verdict["status"] != "equal":
                kept = args.out / "answers"
                kept.mkdir(exist_ok=True)
                stem = case["name"].replace("/", "_")
                for side, a in answers.items():
                    if "bytes" in a:
                        (kept / f"{stem}.{side}.bin").write_bytes(a["bytes"])
            record = {
                "name": case["name"],
                "expect": case["expect"],
                "query": case["query"].hex(),
                **{
                    side: (
                        {
                            "sha256": hashlib.sha256(a["bytes"]).hexdigest(),
                            "size": len(a["bytes"]),
                            "ms": a["ms"],
                            "head": base64.b64encode(a["bytes"][:512]).decode(),
                        }
                        if "bytes" in a
                        else a
                    )
                    for side, a in answers.items()
                },
                "verdict": verdict,
            }
            with (args.out / "cases.jsonl").open("a") as stream:
                stream.write(json.dumps(record) + "\n")
            print(
                f"{verdict['status']:8} {case['name']} {verdict.get('detail', '')}",
                flush=True,
            )
    finally:
        wire.close()
    summary = {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "pinned_mc": {
            **mc,
            "root_hash": mc["root_hash"].hex(),
            "file_hash": mc["file_hash"].hex(),
        },
        "pinned_wc": {
            **wc,
            "root_hash": wc["root_hash"].hex(),
            "file_hash": wc["file_hash"].hex(),
        },
        "cpp": args.cpp,
        "rust": args.rust,
        "workchain_transactions": wc_tx is not None,
        "cases": len(results),
        "counts": {
            s: sum(r["status"] == s for r in results) for s in ("equal", "differ")
        },
        "differ": [r["name"] for r in results if r["status"] != "equal"],
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary["counts"]))
    return 0 if not summary["differ"] else 1


def judge(codec, case, answers):
    if any("bytes" not in a for a in answers.values()):
        same = answers["cpp"] == answers["rust"]
        return {"status": "equal" if same else "differ", "detail": "transport"}
    cpp, rust = answers["cpp"]["bytes"], answers["rust"]["bytes"]
    if case["expect"] == "exact":
        if cpp == rust:
            return {"status": "equal"}
        return {"status": "differ", "detail": describe(codec, cpp, rust)}
    if case["expect"] == "error":
        a, b = error_of(codec, cpp), error_of(codec, rust)
        if a is not None and a == b:
            return {"status": "equal", "detail": f"{a[0]} {a[1]}"}
        return {"status": "differ", "detail": describe(codec, cpp, rust)}
    a, b = (
        shape(codec, cpp, set(case["ignore"])),
        shape(codec, rust, set(case["ignore"])),
    )
    if a == b:
        return {"status": "equal"}
    return {
        "status": "differ",
        "detail": f"cpp={json.dumps(a)[:200]} rust={json.dumps(b)[:200]}",
    }


def describe(codec, cpp, rust):
    def one(data):
        err = error_of(codec, data)
        if err:
            return f"error {err[0]} {err[1]!r}"
        return f"{data[:4].hex()} {len(data)}B"

    return f"cpp={one(cpp)} rust={one(rust)}"


if __name__ == "__main__":
    raise SystemExit(main())
