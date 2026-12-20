#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
"""Compare the JSON-RPC and diagnostics surface of a Rust node with a native one.

Both servers must follow the same chain: the native side is an existing local
node's JSON-RPC server, the Rust side a node synced from that network. The
driver pins a masterchain block both have applied (a few blocks below the
lower head) and sends every method both servers list, with the same request
body, to both. It records the HTTP status and the body of each answer and
classifies the pair:

- `equal`: the bodies are the same JSON value;
- `payload`: the envelopes differ but the results (or error codes) agree once
  the Rust envelope fields (`ok`, `@extra`, `@type`) and the native ones
  (`jsonrpc`, `id`, `error.data`) are set aside;
- `differ`: the results or the error codes disagree;
- `head`: the answer depends on each server's own head or clock (the
  masterchain info, the consensus status), so only its keys are compared.

It also probes the HTTP diagnostics endpoints of both servers and records
their status codes and content types. Every request and both answers go to
`<out>/cases.jsonl`, the verdicts to `<out>/summary.json`.

    python3 ci/interop/jsonrpc_compare.py --cpp http://127.0.0.1:8016 \\
        --rust http://127.0.0.1:8191 --out "$OUT"
"""

import argparse
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

ELECTOR = "-1:" + "33" * 32
CONFIG = "-1:" + "55" * 32
ABSENT = "0:" + "77" * 32
ROOT_SHARD = "-9223372036854775808"
DIAGNOSTICS = ("/healthcheck", "/readyz", "/api-info", "/health", "/", "/openapi.json")
RUST_ENVELOPE = ("ok", "@extra", "@type")
NATIVE_ENVELOPE = ("jsonrpc", "id")
HEAD_DEPENDENT = ("getMasterchainInfo", "getConsensusBlock", "getOutMsgQueueSize")


def post(base, body, timeout=30):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    request = urllib.request.Request(
        base + "/jsonRPC", data=data, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()
    except (urllib.error.URLError, TimeoutError) as error:
        return None, str(error).encode()


def get(base, path, timeout=10):
    try:
        with urllib.request.urlopen(base + path, timeout=timeout) as response:
            return (
                response.status,
                response.headers.get("Content-Type"),
                response.read(),
            )
    except urllib.error.HTTPError as error:
        return error.code, error.headers.get("Content-Type"), error.read()
    except (urllib.error.URLError, TimeoutError) as error:
        return None, None, str(error).encode()


def parse(body):
    try:
        return json.loads(body)
    except ValueError:
        return None


def strip(value):
    """The value without the Rust type tags, recursively."""
    if isinstance(value, dict):
        return {k: strip(v) for k, v in value.items() if k not in RUST_ENVELOPE}
    if isinstance(value, list):
        return [strip(v) for v in value]
    return value


def outcome(answer):
    """('result', value) or ('error', code) of either envelope, or None."""
    if not isinstance(answer, dict):
        return None
    if "result" in answer and answer.get("ok", True) is not False:
        return "result", strip(answer["result"])
    error = answer.get("error")
    if isinstance(error, dict):
        return "error", error.get("code")
    if "code" in answer:
        return "error", answer.get("code")
    return None


def keys(value):
    return sorted(value) if isinstance(value, dict) else type(value).__name__


def classify(method, cpp, rust):
    if cpp == rust:
        return "equal"
    left, right = outcome(cpp), outcome(rust)
    if left is None or right is None:
        return "differ"
    if method in HEAD_DEPENDENT and left[0] == right[0] == "result":
        return "head" if keys(left[1]) == keys(right[1]) else "differ"
    return "payload" if left == right else "differ"


def methods(base):
    status, _, body = get(base, "/api-info")
    if status == 200:
        listed = parse(body) or {}
        return set(listed.get("methods", []))
    return None


def build_cases(pin, wc_pin):
    mc = {"workchain": -1, "shard": ROOT_SHARD, "seqno": pin["seqno"]}
    wc = {"workchain": 0, "shard": ROOT_SHARD, "seqno": wc_pin}
    at = {"seqno": pin["seqno"]}
    cases = [
        ("getMasterchainInfo", {}),
        ("getConsensusBlock", {}),
        ("getOutMsgQueueSize", {}),
        ("lookupBlock", mc),
        ("lookupBlock", wc),
        ("getBlockHeader", mc),
        ("getBlockHeader", wc),
        ("getShards", at),
        ("shards", at),
        ("getMasterchainBlockSignatures", at),
        ("getShardBlockProof", wc),
        ("getBlockTransactions", dict(mc, count=4)),
        ("getBlockTransactions", dict(wc, count=4)),
        ("getBlockTransactionsExt", dict(mc, count=4)),
        ("getConfigParam", dict(at, config_id=34)),
        ("getConfigParam", dict(at, config_id=0)),
        ("getConfigAll", at),
        ("getLibraries", {"libraries": ["00" * 32]}),
        ("getTransactions", {"address": ELECTOR, "limit": 3}),
        ("getTransactionsStd", {"address": ELECTOR, "limit": 3}),
        ("tryLocateTx", {"source": ELECTOR, "destination": CONFIG, "created_lt": 1}),
        (
            "tryLocateResultTx",
            {"source": ELECTOR, "destination": CONFIG, "created_lt": 1},
        ),
        (
            "tryLocateSourceTx",
            {"source": ELECTOR, "destination": CONFIG, "created_lt": 1},
        ),
        ("detectAddress", {"address": ELECTOR}),
        (
            "detectAddress",
            {"address": "Ef8zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM0vF"},
        ),
        ("packAddress", {"address": ELECTOR}),
        (
            "unpackAddress",
            {"address": "Ef8zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM0vF"},
        ),
        ("detectHash", {"hash": "33" * 32}),
        ("estimateFee", {"address": ABSENT, "body": ""}),
        ("sendBoc", {"boc": "AAAA"}),
        ("sendBocReturnHash", {"boc": "AAAA"}),
        ("sendQuery", {"address": ABSENT, "body": ""}),
        ("getTokenData", {"address": ELECTOR}),
    ]
    for method in (
        "getAddressBalance",
        "getAddressState",
        "getAddressInformation",
        "getExtendedAddressInformation",
        "getWalletInformation",
    ):
        for address in (ELECTOR, ABSENT):
            cases.append((method, dict(at, address=address)))
    for method in ("runGetMethod", "runGetMethodStd"):
        cases.append(
            (method, dict(at, address=ELECTOR, method="active_election_id", stack=[]))
        )
    errors = [
        ("error/unknown-method", {"method": "noSuchMethod", "params": {}}),
        ("error/missing-param", {"method": "getAddressBalance", "params": {}}),
        (
            "error/bad-address",
            {"method": "getAddressBalance", "params": {"address": "zz"}},
        ),
        (
            "error/future-seqno",
            {"method": "lookupBlock", "params": dict(mc, seqno=2**31 - 1)},
        ),
        ("error/no-jsonrpc-version", {"id": 1, "method": "getMasterchainInfo"}),
    ]
    return cases, errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpp", required=True, help="native JSON-RPC base URL")
    parser.add_argument("--rust", required=True, help="Rust JSON-RPC base URL")
    parser.add_argument(
        "--behind", type=int, default=8, help="pin this far below the lower head"
    )
    parser.add_argument(
        "--out", type=Path, required=True, help="new evidence directory"
    )
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    request = {"jsonrpc": "2.0", "id": 1, "method": "getMasterchainInfo", "params": {}}
    heads = []
    for base in (args.cpp, args.rust):
        answer = outcome(parse(post(base, request)[1]))
        if answer is None or answer[0] != "result":
            raise SystemExit(f"{base}: no masterchain info")
        heads.append(int(answer[1]["last"]["seqno"]))
    pin = {"seqno": min(heads) - args.behind}
    shards = dict(request, method="getShards", params={"seqno": pin["seqno"]})
    found = outcome(parse(post(args.cpp, shards)[1]))
    wc_pin = None
    if found and found[0] == "result":
        for shard in found[1].get("shards", []):
            if int(shard.get("workchain", -1)) == 0:
                wc_pin = int(shard["seqno"])
    if wc_pin is None:
        raise SystemExit("cannot find the workchain block of the pin")
    cases, errors = build_cases(pin, wc_pin)
    listed = {"cpp": methods(args.cpp), "rust": methods(args.rust)}
    verdicts = {}
    with (args.out / "cases.jsonl").open("w") as stream:
        bodies = [
            (
                f"{method}/{i}",
                {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            )
            for i, (method, params) in enumerate(cases)
        ]
        bodies += [
            (name, dict({"jsonrpc": "2.0", "id": 1}, **body)) for name, body in errors
        ]
        bodies.append(("error/not-json", b"not json"))
        for name, body in bodies:
            (cpp_status, cpp_body), (rust_status, rust_body) = (
                post(args.cpp, body),
                post(args.rust, body),
            )
            method = (
                body["method"] if isinstance(body, dict) and "method" in body else name
            )
            cpp, rust = parse(cpp_body), parse(rust_body)
            verdict = classify(method, cpp, rust)
            verdicts[name] = verdict
            record = {
                "name": name,
                "request": body if isinstance(body, dict) else body.decode(),
                "cpp": {
                    "status": cpp_status,
                    "body": cpp
                    if cpp is not None
                    else cpp_body.decode(errors="replace"),
                },
                "rust": {
                    "status": rust_status,
                    "body": rust
                    if rust is not None
                    else rust_body.decode(errors="replace"),
                },
                "verdict": verdict,
            }
            stream.write(json.dumps(record) + "\n")
            print(f"{verdict:8} {name} cpp={cpp_status} rust={rust_status}")
    diagnostics = {}
    for path in DIAGNOSTICS:
        sides = {}
        for side, base in (("cpp", args.cpp), ("rust", args.rust)):
            status, content_type, body = get(base, path)
            sides[side] = {
                "status": status,
                "content_type": content_type,
                "bytes": len(body),
            }
        diagnostics[path] = sides
        print(
            f"diag     {path} cpp={sides['cpp']['status']} rust={sides['rust']['status']}"
        )
    counts = {}
    for verdict in verdicts.values():
        counts[verdict] = counts.get(verdict, 0) + 1
    summary = {
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "heads": {"cpp": heads[0], "rust": heads[1]},
        "pinned_mc_seqno": pin["seqno"],
        "pinned_wc_seqno": wc_pin,
        "methods": {
            side: sorted(value) if value is not None else None
            for side, value in listed.items()
        },
        "only_cpp": sorted(listed["cpp"] - listed["rust"])
        if all(listed.values())
        else None,
        "only_rust": sorted(listed["rust"] - listed["cpp"])
        if all(listed.values())
        else None,
        "counts": counts,
        "verdicts": verdicts,
        "diagnostics": diagnostics,
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(counts))


if __name__ == "__main__":
    main()
