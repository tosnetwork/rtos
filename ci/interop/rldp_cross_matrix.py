#!/usr/bin/env python3
"""Cross-implementation RLDP transfer matrix between the native reference peer
and the Rust peer, over real UDP inside an isolated network namespace:

    python3 ci/interop/run_network_namespace.py python3 ci/interop/rldp_cross_matrix.py \\
        --cpp-peer "$NET_PEER" --rust-peer "$RUST_NET_PEER" --out "$OUT" --scratch "$SCRATCH"

Each side resolves the other through the DHT and then queries it over RLDP2
for answers of chosen sizes, answer limits and server delays (see
net_peer/net-peer.cpp and adnl/examples/interop_net_peer.rs). Both directions
run the same cases:

* size: answers from empty to multi-megabyte, each at its exact answer limit
  (the rldp.answer envelope included) and, for the short and long TL byte
  forms, one byte below it, which must be refused;
* timeout: a server delay inside the ten-second query deadline is answered,
  one beyond it ends at the deadline without an answer;
* retry: the size cases are repeated with packet loss and delay on loopback,
  which the transfer must recover from;
* v1: the native reference no longer implements RLDP v1, so a Rust v1 query to
  it must stay unanswered. That is the explicit unsupported record for v1.
"""

import argparse
import contextlib
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

ZERO_STATE = hashlib.sha256(b"rldp-cross-matrix zero state").hexdigest()
PORTS = {"C": 41100, "R": 41200}
IMPL = {"C": "cpp", "R": "rust"}
QUERY_TIMEOUT_MS = 10_000
LOSS = ["loss", "10%", "delay", "5ms"]


def pad4(n):
    return (n + 3) // 4 * 4


def answer_wire_bytes(size):
    """Size of the rldp.answer object carrying `size` payload bytes."""
    tl_bytes = pad4(1 + size) if size < 254 else pad4(4 + size)
    return 4 + 32 + tl_bytes


def size_cases():
    cases = []
    for size in (0, 1, 253, 254, 1024, 65_536, 1 << 20, 4 << 20):
        cases.append((f"size_{size}_exact", size, answer_wire_bytes(size), 0, "answer"))
    for size in (0, 253, 254, 1024):
        cases.append(
            (f"size_{size}_below", size, answer_wire_bytes(size) - 1, 0, "refusal")
        )
    return cases


def timeout_cases():
    limit = answer_wire_bytes(1024)
    return [
        ("delay_inside_deadline", 1024, limit, 7_000, "answer"),
        ("delay_beyond_deadline", 1024, limit, 13_000, "deadline"),
    ]


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def read_events(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def evaluate_case(case, event):
    """Return (ok, reason) for one expected case and the querier's event."""
    _, size, limit, delay, expect = case
    if event is None:
        return False, "no result recorded"
    if (event.get("size"), event.get("limit")) != (size, limit):
        return False, "result does not match the case"
    outcome = event.get("outcome")
    elapsed = event.get("elapsed_ms", -1)
    if expect == "answer":
        if outcome != "answer" or event.get("bytes") != size:
            return False, f"expected the complete answer, got {outcome}"
        if elapsed < delay:
            return False, "answered before the server delay"
        return True, ""
    if expect == "refusal":
        return (outcome != "answer", f"outcome {outcome}")
    if expect == "deadline":
        if outcome == "answer":
            return False, "answered after the deadline"
        if elapsed < QUERY_TIMEOUT_MS - 500:
            return False, f"ended at {elapsed} ms, before the deadline"
        if elapsed > QUERY_TIMEOUT_MS + 3_000:
            return False, f"ended at {elapsed} ms, long after the deadline"
        return True, ""
    if expect == "unsupported":
        return (outcome != "answer", f"outcome {outcome}")
    raise ValueError(expect)


def evaluate(cases, events, querier):
    results = {}
    by_case = {
        e.get("case"): e
        for e in events.get(querier, [])
        if e.get("event") == "rldp_query"
    }
    for index, case in enumerate(cases):
        ok, reason = evaluate_case(case, by_case.get(index))
        results[case[0]] = {"ok": ok, "reason": reason, "event": by_case.get(index)}
    return results


def print_node(peer, name, run_dir):
    path = run_dir / f"{name}.node.json"
    subprocess.run(
        [
            str(peer),
            "--addr",
            f"127.0.0.1:{PORTS[name]}",
            "--keys-tag",
            f"rldp-cross-matrix/{name}",
            "--print-node",
            str(path),
        ],
        check=True,
        timeout=60,
    )
    return json.loads(path.read_text())


def run_pair(peers, run_dir, db_dir, queries, duration, rust_v1=False):
    nodes = {name: print_node(peers[IMPL[name]], name, run_dir) for name in PORTS}
    ids = {name: node["member_id"].upper() for name, node in nodes.items()}
    processes = {}
    logs = contextlib.ExitStack()
    for name, other in (("C", "R"), ("R", "C")):
        args = [
            str(peers[IMPL[name]]),
            "--db",
            str(db_dir / f"{name}.db"),
            "--addr",
            f"127.0.0.1:{PORTS[name]}",
            "--keys-tag",
            f"rldp-cross-matrix/{name}",
            "--role",
            "rldp",
            "--zero-state",
            ZERO_STATE,
            "--target",
            ids[other],
            "--member",
            ids[other],
            "--duration",
            str(duration),
            "--events",
            str(run_dir / f"{name}.jsonl"),
            "--rldp-timeout-ms",
            str(QUERY_TIMEOUT_MS),
        ]
        if name == "R":
            args += ["--bootstrap", nodes["C"]["dht_node"]]
            if rust_v1:
                args.append("--rldp-v1")
        for size, limit, delay in queries.get(name, []):
            args += ["--rldp-query", f"{size}:{limit}:{delay}"]
        log = logs.enter_context((run_dir / f"{name}.log").open("w"))
        processes[name] = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
        if name == "C":
            time.sleep(1)
    codes = {}
    with logs:
        for name, process in processes.items():
            try:
                codes[name] = process.wait(timeout=duration + 60)
            except subprocess.TimeoutExpired:
                process.kill()
                codes[name] = process.wait()
    return ids, codes, {name: read_events(run_dir / f"{name}.jsonl") for name in PORTS}


def run_matrix(
    peers,
    out,
    scratch,
    label,
    cases,
    duration,
    netem=None,
    rust_v1=False,
    sides=("C", "R"),
):
    run_dir = out / label
    db_dir = scratch / label
    run_dir.mkdir(parents=True)
    db_dir.mkdir(parents=True)
    if netem:
        subprocess.run(
            ["tc", "qdisc", "replace", "dev", "lo", "root", "netem"] + netem, check=True
        )
    try:
        queries = {side: [(c[1], c[2], c[3]) for c in cases] for side in sides}
        ids, codes, events = run_pair(
            peers, run_dir, db_dir, queries, duration, rust_v1
        )
    finally:
        if netem:
            subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], check=False)
    directions = {}
    for side in sides:
        other = "R" if side == "C" else "C"
        directions[f"{IMPL[side]}->{IMPL[other]}"] = evaluate(cases, events, side)
    checks = {
        f"{direction}/{name}": result["ok"]
        for direction, results in directions.items()
        for name, result in results.items()
    }
    for name, code in codes.items():
        checks[f"exit_zero/{name}"] = code == 0
    served = {
        name: sum(1 for e in events[name] if e.get("event") == "rldp_served")
        for name in PORTS
    }
    result = {
        "run": label,
        "netem": netem,
        "rust_rldp_v1": rust_v1,
        "ids": ids,
        "exit_codes": codes,
        "served": served,
        "directions": directions,
        "checks": checks,
        "failed": sorted(k for k, ok in checks.items() if not ok),
    }
    result["passed"] = not result["failed"]
    (run_dir / "result.json").write_text(
        json.dumps(result, indent=1, sort_keys=True) + "\n"
    )
    return result


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--cpp-peer", type=Path, required=True)
    parser.add_argument("--rust-peer", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--duration", type=int, default=150)
    args = parser.parse_args()
    from network_faults import require_namespace

    require_namespace()
    if args.out.exists() or args.scratch.exists():
        raise SystemExit("output and scratch directories must not exist")
    args.out.mkdir(parents=True)
    args.scratch.mkdir(parents=True)
    peers = {"cpp": args.cpp_peer.resolve(), "rust": args.rust_peer.resolve()}
    sizes = size_cases()
    retry = [c for c in sizes if c[4] == "answer"]
    v1 = [("v1_query", 1024, answer_wire_bytes(1024), 0, "unsupported")]
    results = [
        run_matrix(peers, args.out, args.scratch, "size", sizes, args.duration),
        run_matrix(
            peers, args.out, args.scratch, "timeout", timeout_cases(), args.duration
        ),
        run_matrix(
            peers,
            args.out,
            args.scratch,
            "retry-loss",
            retry,
            args.duration,
            netem=LOSS,
        ),
        run_matrix(
            peers,
            args.out,
            args.scratch,
            "v1-unsupported",
            v1,
            60,
            rust_v1=True,
            sides=("R",),
        ),
    ]
    summary = {
        "zero_state": ZERO_STATE,
        "query_timeout_ms": QUERY_TIMEOUT_MS,
        "peers": {
            k: {"path": str(v), "sha256": sha256_file(v)} for k, v in peers.items()
        },
        "runs": results,
        "passed": all(r["passed"] for r in results),
    }
    (args.out / "summary.json").write_text(
        json.dumps(summary, indent=1, sort_keys=True) + "\n"
    )
    for r in results:
        print(f"{r['run']}: {'PASS' if r['passed'] else 'FAIL'} failed={r['failed']}")
    raise SystemExit(0 if summary["passed"] else 1)


if __name__ == "__main__":
    main()
