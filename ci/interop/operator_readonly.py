#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
"""Check the operator RPCs of two local nodes at one positive masterchain height."""

import argparse
import base64
import hashlib
import http.client
import json
import re
import sys
from pathlib import Path

ROOT_SHARD = "-9223372036854775808"
COMMIT = r"[0-9a-f]{40}"
COMMIT_DATE = r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}"
MAX_BODY = 2 * 1024 * 1024
# TOS 37b4ff0a5, crypto/pq/pq-launch-limits.h, max_total_validators.
MAX_VALIDATORS = 21


def require(condition, message):
    if not condition:
        raise ValueError(message)


def compact(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode()


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON member")
    return obj


def invalid_number(token):
    raise ValueError(f"invalid JSON number {token}")


def rpc_result(body):
    """Validate the complete reply, then slice the top-level value on the wire."""
    text = body.decode("utf-8")
    decoder = json.JSONDecoder(object_pairs_hook=unique, parse_constant=invalid_number)
    reply = decoder.decode(text)
    require(isinstance(reply, dict), "expected one JSON-RPC object")
    require("error" not in reply, f"RPC failed: {reply.get('error')}")
    require(reply.keys() == {"jsonrpc", "id", "result"}, "wrong envelope fields")
    require(
        reply["jsonrpc"] == "2.0" and type(reply["id"]) is int and reply["id"] == 1,
        "wrong JSON-RPC version or id",
    )
    # The decoder has checked the syntax, including separators and trailing text.
    pos = text.index("{") + 1
    for _ in reply:
        key, pos = decoder.raw_decode(text, re.compile(r"\s*").match(text, pos).end())
        start = re.compile(r"\s*:\s*").match(text, pos).end()
        value, pos = decoder.raw_decode(text, start)
        if key == "result":
            return value, text[start:pos].encode("utf-8")
        pos = text.index(",", pos) + 1
    raise ValueError("missing result")


def uint(value, name):
    require(type(value) is int and 0 <= value < 2**32, f"invalid {name}")
    return value


def fields(obj, names):
    require(
        isinstance(obj, dict) and list(obj) == names.split(),
        f"expected ordered {names}",
    )


def block_id(obj, ordered=False):
    names = "@type workchain shard seqno root_hash file_hash"
    if ordered:
        fields(obj, names)
    require(
        isinstance(obj, dict) and obj.keys() == set(names.split()),
        "incomplete block id",
    )
    require(
        obj["@type"] == "tos.blockIdExt"
        and obj["shard"] == ROOT_SHARD
        and type(obj["workchain"]) is int
        and obj["workchain"] == -1,
        "not masterchain",
    )
    require(uint(obj["seqno"], "seqno") > 0, "no post-genesis block")
    for name in ("root_hash", "file_hash"):
        value = obj[name]
        require(isinstance(value, str), f"invalid {name}")
        raw = base64.b64decode(value, validate=True)
        require(
            len(raw) == 32 and base64.b64encode(raw).decode() == value,
            f"invalid {name}",
        )
    return obj


def readiness(body):
    ready = json.loads(
        body.decode(), object_pairs_hook=unique, parse_constant=invalid_number
    )
    require(
        isinstance(ready, dict) and ready.get("ready") is True and "error" not in ready,
        "node is not ready",
    )
    now = uint(ready.get("node_time"), "node_time")
    last = uint(ready.get("last_block_utime"), "last_block_utime")
    lag = uint(ready.get("sync_lag_seconds"), "sync_lag_seconds")
    require(lag == max(0, now - last) and lag < 60, "inconsistent or stale readiness")
    return block_id(ready.get("last_block"))


def expected_version(client, commit, date):
    for value, pattern in ((commit, COMMIT), (date, COMMIT_DATE)):
        require(
            value == "null" or re.fullmatch(pattern, value),
            f"invalid expected build value {value}",
        )
    return {
        "client": client,
        "commit": None if commit == "null" else commit,
        "commit_date": None if date == "null" else date,
        "rpc_api": 1,
        "role": "node",
    }


def decimal(value):
    require(
        isinstance(value, str)
        and re.fullmatch(r"0|[1-9][0-9]*", value)
        and int(value) < 2**64,
        "expected unsigned decimal string",
    )


def production(result, block):
    fields(result, "block block_utime validators")
    require(block_id(result["block"], ordered=True) == block, "wrong production block")
    uint(result["block_utime"], "block_utime")
    rows = result["validators"]
    require(
        isinstance(rows, list) and 0 < len(rows) <= MAX_VALIDATORS,
        "missing or oversized validator list",
    )
    previous = "0" * 64
    recorded = 0
    for row in rows:
        fields(row, "validator_id weight stats")
        key = row["validator_id"]
        require(
            isinstance(key, str)
            and re.fullmatch("[0-9a-f]{64}", key)
            and key > previous,
            "invalid, zero, duplicate or unordered validator id",
        )
        previous = key
        decimal(row["weight"])
        stats = row["stats"]
        if stats is None:
            continue
        fields(stats, "mc_blocks shard_blocks")
        for counter in stats.values():
            fields(counter, "total last_updated")
            decimal(counter["total"])
            uint(counter["last_updated"], "last_updated")
        recorded += 1
    # The live comparison needs a populated sample even though any one row may be null.
    require(recorded, "no recorded counters in live sample")
    return recorded


def endpoint(url):
    match = re.fullmatch(
        r"http://127\.0\.0\.1:([0-9]{1,5})(?:/(?:jsonRPC/?)?)?",
        url,
    )
    require(match, "expected http://127.0.0.1:PORT")
    port = int(match.group(1))
    require(0 < port <= 65535, "invalid local port")
    return port


class Node:
    def __init__(self, url, out):
        self.port = endpoint(url)
        self.out = out
        self.out.mkdir()

    def query(self, name, params=None):
        path = "/" + name
        data = None
        if params is not None:
            path = "/jsonRPC"
            data = compact(
                {"jsonrpc": "2.0", "id": 1, "method": name, "params": params}
            )
            (self.out / f"{name}.request.json").write_bytes(data)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            connection.request(
                "GET" if data is None else "POST",
                path,
                body=data,
                headers={} if data is None else {"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            kind = (
                response.headers.get_content_type()
                if "Content-Type" in response.headers
                else None
            )
            body = response.read(MAX_BODY + 1)
            (self.out / f"{name}.body").write_bytes(body)
            (self.out / f"{name}.http.json").write_bytes(
                compact({"status": response.status, "type": kind})
            )
            require(len(body) <= MAX_BODY, "oversized response")
            require(response.length in (None, 0), "truncated HTTP body")
            require(response.status == 200, f"HTTP {response.status}")
            require(
                kind
                == (
                    "text/plain"
                    if name in ("healthcheck", "livez")
                    else "application/json"
                ),
                f"unexpected content type {kind}",
            )
            if data is None:
                return body
            value, raw = rpc_result(body)
            (self.out / f"{name}.result.json").write_bytes(raw)
            return value, raw
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise ValueError(f"{self.out.name}/{name}: {exc}") from exc
        finally:
            connection.close()


def compare(args):
    versions = {}
    nodes = {}
    heads = {}
    for side, client in (("cpp", "tos"), ("rust", "rtos")):
        node = Node(getattr(args, side), args.out / side)
        nodes[side] = node
        require(node.query("healthcheck") == b"OK", f"{side} failed healthcheck")
        if side == "rust":
            require(node.query("livez") == b"OK", "rust failed livez")
        heads[side] = readiness(node.query("readyz"))
        want = expected_version(
            client, getattr(args, side + "_commit"), getattr(args, side + "_date")
        )
        version, raw = node.query("getVersion", {})
        require(raw == compact(want), f"{side} wrong version or build, expected {want}")
        versions[side] = version
    seqno = args.seqno
    require(
        0 < seqno <= min(h["seqno"] for h in heads.values()),
        "requested height is not available on both nodes",
    )
    params = {"workchain": -1, "shard": ROOT_SHARD, "seqno": seqno}
    pinned = {}
    for side, node in nodes.items():
        pinned[side] = block_id(node.query("lookupBlock", params)[0])
        require(pinned[side]["seqno"] == seqno, f"{side} returned another height")
        if heads[side]["seqno"] == seqno:
            require(heads[side] == pinned[side], f"{side} head changed identity")
    block = pinned["cpp"]
    require(block == pinned["rust"], "masterchain block identities disagree")
    results = {
        side: node.query("getBlockProduction", {"seqno": seqno})
        for side, node in nodes.items()
    }
    data, wire = results["cpp"]
    require(wire == results["rust"][1], "getBlockProduction result bytes differ")
    recorded = production(data, block)
    require(compact(data) == wire, "noncanonical production result")
    return {
        "versions": versions,
        "heads": heads,
        "block": block,
        "validators": len(data["validators"]),
        "recorded": recorded,
        "bytes": len(wire),
        "sha256": hashlib.sha256(wire).hexdigest(),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for side in ("cpp", "rust"):
        parser.add_argument("--" + side, required=True)
        parser.add_argument(
            f"--{side}-commit",
            required=True,
            help="Expected build commit, or literal null",
        )
        parser.add_argument(
            f"--{side}-date",
            required=True,
            help="Expected build commit date, or literal null",
        )
    parser.add_argument("--seqno", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    require(
        0 < args.seqno < 2**31,
        "expected a positive, explicit masterchain sequence number",
    )
    require(endpoint(args.cpp) != endpoint(args.rust), "distinct endpoints required")
    args.out.mkdir(parents=True)
    try:
        summary = compare(args)
    except (OSError, ValueError) as err:
        (args.out / "failure.txt").write_text(str(err) + "\n")
        raise
    (args.out / "summary.json").write_bytes(compact(summary) + b"\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(str(error))
