#!/usr/bin/env python3
"""Two-implementation DHT discovery and overlay membership matrix.

Run inside an isolated network namespace:

    python3 ci/interop/run_network_namespace.py python3 ci/interop/net_peer_matrix.py \\
        --cpp-peer "$NET_PEER" --rust-peer "$RUST_NET_PEER" --out "$OUT"

Every run starts one native reference member (C), one Rust member (R), one
Rust intruder (Ri) that probes C and one native intruder (Ci) that probes R.
In the cpp-bootstrap topology C is the only static DHT node; in rust-bootstrap
R is. Each process records its observations (see net_peer/net-peer.cpp and
adnl/examples/interop_net_peer.rs); this script only compares them:

* DHT discovery: each member resolves the other implementation's ADNL address
  from the DHT and finds it among the public overlay's DHT-published nodes.
* Membership: each member's overlay.ping over the fixed-member overlay is
  answered by the other implementation; each intruder's identical ping is
  refused, after the same target answered the intruder over the public overlay.
* Wrong overlay: a ping over an overlay ID the other side does not have is
  never answered, after the public-overlay control was answered.

Red controls rerun a topology with one rule deliberately violated: the
members admit the intruders (admit-intruders) or both members create the
same "wrong" overlay (shared-wrong). A control passes only if the checks of
the violated rule fail and every other check still holds.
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

ZERO_STATE = hashlib.sha256(b"net-peer-matrix zero state").hexdigest()
PORTS = {"C": 40100, "R": 40200, "Ci": 40300, "Ri": 40400}
IMPL = {"C": "cpp", "R": "rust", "Ci": "cpp", "Ri": "rust"}
TOPOLOGIES = ("cpp-bootstrap", "rust-bootstrap")
CONTROLS = ("admit-intruders", "shared-wrong")
MIN_REFUSAL_ATTEMPTS = 3


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def read_events(path):
    events = []
    if not path.exists():
        return events
    for line in path.read_text().splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def evaluate(events, ids):
    """Return the named checks of one run.

    `events` maps a process name (C, R, Ci, Ri) to its parsed events and `ids`
    maps it to its member short ID (upper-case hex).
    """
    checks = {}

    def probes(name, probe):
        return [
            e
            for e in events.get(name, [])
            if e.get("event") == "probe" and e.get("probe") == probe
        ]

    def found(name, event, target):
        return any(
            e.get("event") == event and e.get("target", "").upper() == target
            for e in events.get(name, [])
        )

    def control_first(name, probe):
        """The first refusal-probe attempt follows an answered public ping."""
        times = [
            e["t"] for e in probes(name, "public_ping") if e.get("outcome") == "answer"
        ]
        attempts = probes(name, probe)
        return bool(times) and all(e["t"] >= min(times) for e in attempts)

    for member, other in (("C", "R"), ("R", "C")):
        direction = f"{IMPL[member]}->{IMPL[other]}"
        checks[f"dht_address/{direction}"] = found(
            member, "dht_address_found", ids[other]
        )
        checks[f"dht_overlay_nodes/{direction}"] = found(
            member, "public_overlay_peer_found", ids[other]
        )
        checks[f"public_ping/{direction}"] = any(
            e.get("outcome") == "answer" for e in probes(member, "public_ping")
        )
        checks[f"member_admitted/{direction}"] = any(
            e.get("outcome") == "answer" for e in probes(member, "private_member_ping")
        )
        wrong = probes(member, "wrong_overlay_ping")
        checks[f"wrong_overlay_refused/{direction}"] = (
            len(wrong) >= MIN_REFUSAL_ATTEMPTS
            and not any(e.get("outcome") == "answer" for e in wrong)
            and control_first(member, "wrong_overlay_ping")
        )
    for intruder, target in (("Ri", "C"), ("Ci", "R")):
        direction = f"{IMPL[intruder]}->{IMPL[target]}"
        checks[f"intruder_reaches_public/{direction}"] = any(
            e.get("outcome") == "answer" for e in probes(intruder, "public_ping")
        )
        refused = probes(intruder, "private_nonmember_ping")
        checks[f"nonmember_refused/{direction}"] = (
            len(refused) >= MIN_REFUSAL_ATTEMPTS
            and not any(e.get("outcome") == "answer" for e in refused)
            and control_first(intruder, "private_nonmember_ping")
        )
    for name in PORTS:
        checks[f"finished/{name}"] = any(
            e.get("event") == "finished" for e in events.get(name, [])
        )
    return checks


def violated_rule(control):
    return {
        None: (),
        "admit-intruders": ("nonmember_refused/",),
        "shared-wrong": ("wrong_overlay_refused/",),
    }[control]


def verdict(checks, control):
    """A run passes when every check holds; a control passes when exactly the
    checks of its violated rule fail."""
    prefixes = violated_rule(control)
    failed = sorted(k for k, ok in checks.items() if not ok)
    if not prefixes:
        return not failed, failed
    expected = sorted(k for k in checks if k.startswith(prefixes))
    return failed == expected and bool(expected), failed


def print_nodes(peers, run_dir):
    nodes = {}
    for name, port in PORTS.items():
        path = run_dir / f"{name}.node.json"
        subprocess.run(
            [
                str(peers[IMPL[name]]),
                "--addr",
                f"127.0.0.1:{port}",
                "--keys-tag",
                f"net-peer-matrix/{name}",
                "--print-node",
                str(path),
            ],
            check=True,
            timeout=60,
        )
        nodes[name] = json.loads(path.read_text())
    return nodes


def run_one(peers, out, scratch, topology, control, duration):
    label = topology if control is None else f"{topology}+{control}"
    run_dir = out / label
    run_dir.mkdir(parents=True)
    db_dir = scratch / label
    db_dir.mkdir(parents=True)
    nodes = print_nodes(peers, run_dir)
    ids = {name: node["member_id"].upper() for name, node in nodes.items()}
    bootstrap = "C" if topology == "cpp-bootstrap" else "R"
    wrong = {"C": "net-peer-wrong-cpp", "R": "net-peer-wrong-rust"}
    if control == "shared-wrong":
        wrong = {"C": "net-peer-wrong-shared", "R": "net-peer-wrong-shared"}
    members = {"C": [ids["R"]], "R": [ids["C"]], "Ri": [ids["C"]], "Ci": [ids["R"]]}
    if control == "admit-intruders":
        members["C"].append(ids["Ri"])
        members["R"].append(ids["Ci"])
    targets = {"C": ids["R"], "R": ids["C"], "Ri": ids["C"], "Ci": ids["R"]}
    processes = {}
    logs = contextlib.ExitStack()
    order = [bootstrap] + [n for n in ("C", "R", "Ci", "Ri") if n != bootstrap]
    for name in order:
        args = [
            "--db",
            str(db_dir / f"{name}.db"),
            "--addr",
            f"127.0.0.1:{PORTS[name]}",
            "--keys-tag",
            f"net-peer-matrix/{name}",
            "--role",
            "member" if name in ("C", "R") else "intruder",
            "--zero-state",
            ZERO_STATE,
            "--target",
            targets[name],
            "--duration",
            str(duration),
            "--events",
            str(run_dir / f"{name}.jsonl"),
        ]
        for member in members[name]:
            args += ["--member", member]
        if name != bootstrap:
            args += ["--bootstrap", nodes[bootstrap]["dht_node"]]
        if name in wrong:
            args += ["--wrong-name", wrong[name]]
        log = logs.enter_context((run_dir / f"{name}.log").open("w"))
        processes[name] = subprocess.Popen(
            [str(peers[IMPL[name]]), *args], stdout=log, stderr=subprocess.STDOUT
        )
        if name == bootstrap:
            time.sleep(1)
    codes = {}
    with logs:
        for name, process in processes.items():
            try:
                codes[name] = process.wait(timeout=duration + 60)
            except subprocess.TimeoutExpired:
                process.kill()
                codes[name] = process.wait()
    events = {name: read_events(run_dir / f"{name}.jsonl") for name in PORTS}
    checks = evaluate(events, ids)
    for name, code in codes.items():
        checks[f"exit_zero/{name}"] = code == 0
    passed, failed = verdict(checks, control)
    result = {
        "run": label,
        "topology": topology,
        "control": control,
        "bootstrap": bootstrap,
        "ids": ids,
        "exit_codes": codes,
        "checks": checks,
        "failed": failed,
        "passed": passed,
    }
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
    parser.add_argument(
        "--scratch",
        type=Path,
        required=True,
        help="new directory for the peers' databases",
    )
    parser.add_argument("--duration", type=int, default=150)
    parser.add_argument("--topology", choices=TOPOLOGIES + ("all",), default="all")
    parser.add_argument(
        "--controls", action="store_true", help="also run the red controls"
    )
    args = parser.parse_args()
    from network_faults import require_namespace

    require_namespace()
    if args.out.exists() or args.scratch.exists():
        raise SystemExit("output and scratch directories must not exist")
    args.out.mkdir(parents=True)
    args.scratch.mkdir(parents=True)
    peers = {"cpp": args.cpp_peer.resolve(), "rust": args.rust_peer.resolve()}
    topologies = TOPOLOGIES if args.topology == "all" else (args.topology,)
    runs = [(t, None) for t in topologies]
    if args.controls:
        runs += [(t, c) for t in topologies for c in CONTROLS]
    # Runs share fixed ports, so they are sequential within one namespace.
    results = [
        run_one(peers, args.out, args.scratch, t, c, args.duration) for t, c in runs
    ]
    summary = {
        "zero_state": ZERO_STATE,
        "peers": {
            k: {"path": str(v), "sha256": sha256_file(v)} for k, v in peers.items()
        },
        "duration": args.duration,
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
