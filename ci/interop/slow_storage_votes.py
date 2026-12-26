#!/usr/bin/env python3
"""Measure whether a Rust validator with slow storage casts its votes in time.

`run` starts a fresh isolated four-member network and delays the storage of the
last member's node database. That member is a Rust node, or a native one when
the network has no Rust member; a native one needs a `disk` scope.
The scopes `all` and `state` need a node built with the `slow-sync-injection`
test feature. The scopes `disk` and `disk-every` slow down every file, directory
and database of any node binary, through the preloaded library `slow_disk.c`,
and leave one line per synchronization in `slow-disk.trace`. The delay is on for
the measured window, then off for a recovery window.

`analyze` reads the logs of a finished run. Every time stamp is a clock of
the same host. For each chain it reports, over the slots whose finalize
certificate the slow member saw inside the measured window:

- how many finalize votes the slow member cast before that certificate; of a
  native slow member, how many of its own certificates hold its own vote, which
  it adds only when the vote is durable and is sent;
- how many native certificates carry the slow member's signature;
- the time from the certificate to the block's acceptance on the slow member;
- how many masterchain blocks the slow member is behind the best other member.
"""

import argparse
import asyncio
import base64
import bisect
import hashlib
import json
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import mixed_matrix as mm
from binary_identity import require_rust_revision
from cpp_baseline import configure_auth_namespace
from network_faults import require_namespace

MEMBERS = 4
LOGGERS = {
    "simplex::session_processor": "trace",
    "simplex::consensus_controller": "trace",
    "simplex::validation_controller": "debug",
    "simplex_resolver": "debug",
    "validator": "debug",
    "rtos::validator::validator_group": "debug",
    "rtos::publication_worker": "debug",
    "rtos::full_node::apply_block": "debug",
}
CHAINS = {-1: "masterchain", 0: "basechain"}
# Scopes of the preloaded library slow_disk.c; the others are hooks in the node.
DISK_SCOPES = ("disk", "disk-every")
ANSI = re.compile(r"\x1b\[[0-9;]*m")
STAMP = r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)"
CERTIFICATE = re.compile(
    r"^" + STAMP + r" Session ([0-9a-f]{64}) finalization reached: slot=s?(\d+) ",
    re.MULTILINE,
)
SENT = re.compile(
    r"^" + STAMP + r" Session ([0-9a-f]{64}) broadcast_vote: sending signed vote$",
    re.MULTILINE,
)
SYNC = re.compile(r"^" + STAMP + r" SLOW_SYNC ", re.MULTILINE)
NATIVE_CERTIFICATE = re.compile(
    r"\[" + STAMP + r"\]\[pool\.cpp:\d+\]"
    r"\[!valgroup\((-1|0),8000000000000000\)\.(\d+)\.SimplexPool\]\s+Obtained certificate for "
    r"FinalizeVote\{id=\{(\d+), ([A-Za-z0-9+/=]+), [^}]*\}\}: ([V.]+)\s*$",
    re.MULTILINE,
)


def unix(stamp):
    head, _, fraction = stamp.partition(".")
    return (
        datetime.strptime(head, "%Y-%m-%d %H:%M:%S").timestamp()
        + float("0." + (fraction or "0"))
    )


def configure_rust(directory, trace):
    """Timestamped log with the phases of votes, validation and acceptance."""
    (directory / "node-log.yml").write_text(
        "appenders:\n  console:\n    kind: console\n    encoder:\n"
        "      pattern: '{d(%Y-%m-%d %H:%M:%S%.6f)} {m}{n}'\n"
        "root:\n  level: info\n  appenders: [console]\nloggers:\n"
        + "".join(
            f"  {name}:\n    level: {level}\n" for name, level in LOGGERS.items()
        )
    )
    path = directory / "config.json"
    config = json.loads(path.read_text())
    config["session_logs_file"] = str(trace)
    path.write_text(json.dumps(config, indent=2) + "\n")


async def heights(endpoints):
    replies = await asyncio.gather(
        *(asyncio.to_thread(mm.rpc, url, "getMasterchainInfo") for url in endpoints),
        return_exceptions=True,
    )
    return [
        None if isinstance(reply, BaseException) else reply["last"]["seqno"]
        for reply in replies
    ]


def build_slow_disk(root):
    library = root / "slow-disk.so"
    source = Path(__file__).with_name("slow_disk.c")
    subprocess.run(
        ["cc", "-shared", "-fPIC", "-O2", "-Wall", "-Werror"]
        + ["-o", str(library), str(source), "-ldl", "-pthread"],
        check=True,
    )
    return library


def disk_syncs(path, begin, end):
    """Count the delayed and the free synchronizations of the window by target."""
    counts = {}
    for line in path.read_text(errors="replace").splitlines():
        stamp, _thread, waited, name = line.split(" ", 3)
        if not begin <= int(stamp) / 1e6 <= end:
            continue
        name = re.sub(r"[0-9A-Fa-f]{16,}|\d+", "#", re.split(r"/(?:rust-|node)", name, maxsplit=1)[-1])
        counts.setdefault(name, [0, 0])[waited == "0"] += 1
    return {
        name: {"delayed": delayed, "free": free}
        for name, (delayed, free) in sorted(counts.items(), key=lambda item: -item[1][0])
    }


def add_latency(milliseconds):
    """Delay every packet of the fixture's own network; the host is refused."""
    require_namespace()
    subprocess.run(
        ["tc", "qdisc", "add", "dev", "lo", "root", "netem"]
        + ["delay", f"{milliseconds}ms", "limit", "1000000"],
        check=True,
    )


async def run(args, root):
    snapshot = args.snapshot
    sys.path.insert(0, str(snapshot / "source/test/tostester/src"))
    from nacl.signing import SigningKey
    from tosapi import tos_api
    from tostester.install import Install
    from tostester.key import Key
    from tostester.network import Network, StartOptions, _write_model

    profile = json.loads(args.genesis_profile.read_text())
    suites = profile["validator_consensus_algorithms"]
    native_count = MEMBERS - args.rust_count
    manifest = snapshot / "manifest.json"
    native_revision = (
        json.loads(manifest.read_text())["cpp_source_commit"]
        if manifest.exists()
        else profile["cpp_revision"]
    )
    slow = MEMBERS - 1
    used = set()
    rust_nodes, native_nodes, endpoints = [], [], []
    network_dir = root / "network"
    network_dir.mkdir()
    async with Network(
        Install(snapshot / "build", snapshot / "source"), network_dir, base_port=args.base_port
    ) as network:
        configure_auth_namespace(network.config, profile)
        for name in (
            "shard_validators",
            "global_id",
            "global_version",
            "genesis_time",
            "bootstrap_validator_set_valid_for",
        ):
            setattr(network.config, name, profile[name])
        network.config.genesis_wallet_seed = hashlib.sha256(
            profile["genesis_wallet_seed_label"].encode()
        ).digest()
        network.config.pq_consensus_suites = sum({{1: 1, 5: 4, 6: 2}[s] for s in suites})
        for consensus in (network.config.mc_consensus, network.config.shard_consensus):
            for key, value in profile["consensus"].items():
                setattr(consensus, key, value)
        dht = network.create_dht_node()
        members = []
        for i in range(MEMBERS):
            transport = Key(
                SigningKey(hashlib.sha256(f"n6-validator-transport-{i}".encode()).digest())
            )
            node = network.create_full_node(validator_key=transport)
            node.make_initial_pq_validator(
                hashlib.sha256(f"n6-validator-id-{i}".encode()).digest(),
                hashlib.sha256(f"n6-validator-seed-{i}".encode()).digest(),
                algorithm_id=suites[i],
            )
            node.announce_to(dht)
            members.append(node)
        generated = network._get_or_generate_zerostate().masterchain
        root_hash = base64.b64encode(generated.root_hash).decode()
        if root_hash != profile["expected_zerostate"]["root_hash"]:
            raise RuntimeError("Generated Genesis differs from the frozen identity")
        await dht.run(StartOptions(threads=1, verbosity=3))
        delay_file = root / "slow-sync-ms"
        delay_file.write_text("0")
        slow_env = {"RTOS_SLOW_SYNC_FILE": str(delay_file)}
        if args.scope in DISK_SCOPES:
            slow_env = {
                "LD_PRELOAD": str(build_slow_disk(root)),
                "RTOS_SLOW_DISK_CONTROL": str(delay_file),
                "RTOS_SLOW_DISK_TRACE": str(root / "slow-disk.trace"),
            }
        for i, node in enumerate(members[:native_count]):
            address = f"127.0.0.1:{mm.reserve_port(mm.socket.SOCK_STREAM, used)}"
            await node.run(
                StartOptions(
                    threads=2,
                    verbosity=3,
                    args=["--json-rpc-address", address, "--skip-key-sync"],
                    env=slow_env if i == slow else {},
                )
            )
            native_nodes.append(node)
            endpoints.append("http://" + address + "/jsonRPC")
        global_config = root / "config.global.json"
        _write_model(
            global_config,
            tos_api.Config_global(
                dht=tos_api.Dht_config_global(
                    static_nodes=tos_api.Dht_nodes(nodes=[dht.signed_address]), k=3, a=3
                ),
                validator=network.zerostate.as_validator_config(),
            ),
        )
        samples = []
        window = {}
        try:
            for i in range(native_count, MEMBERS):
                directory = root / f"rust-{i}"
                address, _ = await mm.prepare_rust(
                    args, directory, i, network, global_config, used, used
                )
                configure_rust(directory, directory / "session-logs")
                extra = slow_env if i == slow else {}
                process, _ = await mm.launch_rust(args, directory, i, extra_env=extra)
                rust_nodes.append({"index": i, "directory": directory, "process": process})
                endpoints.append("http://" + address + "/jsonRPC")
            started = time.monotonic()
            while True:
                last = await heights(endpoints)
                if all(value is not None and value >= args.start_height for value in last):
                    break
                if time.monotonic() - started > args.start_timeout:
                    raise TimeoutError(f"The network did not start: {last}")
                await asyncio.sleep(0.5)
            for phase, delay, seconds in (
                ("measure", args.delay_ms, args.seconds),
                ("recover", 0, args.recovery_seconds),
            ):
                delay_file.write_text(f"{delay} {args.scope}")
                begin = time.time()
                while time.time() - begin < seconds:
                    for node in rust_nodes:
                        if node["process"].returncode is not None:
                            raise RuntimeError(f"Rust {node['index']} exited")
                    samples.append([time.time(), await heights(endpoints)])
                    await asyncio.sleep(1)
                window[phase] = [begin, time.time()]
        finally:
            codes = await asyncio.gather(
                *(mm.stop_rust(node) for node in rust_nodes), return_exceptions=True
            )
            mm.write(
                root / "run.json",
                {
                    "command": sys.argv,
                    "delay_ms": args.delay_ms,
                    "delay_scope": args.scope,
                    "latency_ms": args.latency_ms,
                    "rust_revision": args.rust_revision,
                    "native_revision": native_revision,
                    "slow_member": slow,
                    "native_logs": [str(node.log_path) for node in native_nodes],
                    "native_session_logs": [str(n.session_log_path) for n in native_nodes],
                    "window": window,
                    "masterchain_heights": samples,
                    "rust_exit_codes": [str(code) for code in codes],
                },
            )


def quantiles(values):
    if not values:
        return None
    values = sorted(values)
    at = lambda q: round(values[min(len(values) - 1, int(q * len(values)))] * 1000)
    return {"p50_ms": at(0.5), "p90_ms": at(0.9), "max_ms": round(values[-1] * 1000)}


def share(part, whole):
    return f"{part}/{whole}" + (f" ({100 * part / whole:.0f}%)" if whole else "")


def read_events(path):
    """Session events of one member: session -> list of (time, type, event)."""
    sessions = {}
    for line in path.read_text(errors="replace").splitlines():
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if "events" not in record:
            continue
        rows = sessions.setdefault(record["id"], [])
        for item in record["events"]:
            rows.append((float(item["ts"]), item["event"]))
    return sessions


def analyze(root):
    record = json.loads((root / "run.json").read_text())
    slow = record["slow_member"]
    # A finished run may have been moved.
    moved = lambda path: root / "network" / path.rpartition("/network/")[2]
    native_slow = slow < len(record["native_logs"])
    if native_slow:
        log = ""
        session_log = moved(record["native_session_logs"][slow])
    else:
        directory = root / f"rust-{slow}"
        log = ANSI.sub("", (directory / "node.log").read_text(errors="replace"))
        session_log = directory / "session-logs"
    begin, end = record["window"]["measure"]
    syncs = [unix(s) for s in SYNC.findall(log)]
    native, own = {}, {}
    for i, path in enumerate(record["native_logs"]):
        text = ANSI.sub("", moved(path).read_text(errors="replace"))
        for stamp, chain, cc, slot, _hash, bitmap in NATIVE_CERTIFICATE.findall(text):
            if i == slow:
                own.setdefault((int(chain), int(cc)), {})[int(slot)] = (unix(stamp), bitmap)
                continue
            native.setdefault((int(chain), int(cc), int(slot)), []).append(
                (unix(stamp), bitmap)
            )
    result = {
        "delay_ms": record["delay_ms"],
        "delay_scope": record.get("delay_scope", "all"),
        "window_seconds": round(end - begin, 1),
        "delayed_syncs": sum(begin <= t <= end for t in syncs),
        "chains": {},
    }
    trace = root / "slow-disk.trace"
    if trace.exists():
        result["disk_syncs"] = disk_syncs(trace, begin, end)
        result["delayed_syncs"] = sum(n["delayed"] for n in result["disk_syncs"].values())
    certificates = {}
    for stamp, session, slot in CERTIFICATE.findall(log):
        certificates.setdefault(session, {}).setdefault(int(slot), unix(stamp))
    sent = {}
    for stamp, session in SENT.findall(log):
        sent.setdefault(session, []).append(unix(stamp))
    for session, rows in read_events(session_log).items():
        identity = next(e for _, e in rows if e["@type"] == "consensus.stats.id")
        chain, cc = identity["workchain"], identity["cc_seqno"]
        session = base64.b64decode(session).hex()
        times = {}
        blocks = {}
        for stamp, event in rows:
            kind = event["@type"].rsplit(".", 1)[-1]
            vote = event.get("vote") or {}
            if kind == "voted":
                kind += "." + vote["@type"].rsplit(".", 1)[-1]
            slot = (vote.get("id") or vote or event.get("id") or {}).get("slot")
            if slot is None:
                slot = event.get("target_slot")
            if slot is not None and kind != "voteReceived":
                times.setdefault(slot, {}).setdefault(kind, stamp)
            if kind == "candidateReceived" and slot is not None:
                # An empty candidate names the block of its parent again.
                root_hash = event["block"].get("id", {}).get("root_hash")
                blocks[root_hash] = min(slot, blocks.get(root_hash, slot))
                times[slot]["block"] = root_hash
        # The committee order differs from the member order and between sessions.
        position = identity["idx"]
        stamps = sorted(sent.get(session, []))
        requests = sorted(
            stamp for stamp, event in rows if event["@type"].endswith("stats.voted")
        )
        rows = []
        own_certificates = own.get((chain, cc), {})
        if native_slow:
            certificates[session] = {slot: at for slot, (at, _) in own_certificates.items()}
        for slot, certified in sorted(certificates.get(session, {}).items()):
            seen = times.get(slot, {})
            if not begin <= certified <= end or blocks.get(seen.get("block"), slot) != slot:
                continue
            row = {"slot": slot, "certificate": certified, **seen}
            vote = seen.get("voted.finalizeVote")
            if vote is not None:
                # Signing is synchronous, so a vote is sent before the next vote of
                # this session is requested, or it is not sent at all.
                index = bisect.bisect_left(stamps, vote - 1e-4)
                after = bisect.bisect_right(requests, vote)
                limit = requests[after] if after < len(requests) else float("inf")
                if index < len(stamps) and stamps[index] <= limit + 1e-4:
                    row["sent"] = stamps[index]
            row["in_time"] = (
                own_certificates[slot][1][position] == "V"
                if native_slow
                else row.get("sent") is not None and row["sent"] < certified
            )
            row["native"] = native.get((chain, cc, slot), [])
            rows.append(row)
        gap = lambda a, b, rows=rows: [r[b] - r[a] for r in rows if r.get(a) and r.get(b)]
        certified = [r for r in rows if r["native"]]
        result["chains"].setdefault(CHAINS.get(chain, str(chain)), []).append(
            {
                "session": session[:8],
                "votes_before_certificate": share(
                    sum(r["in_time"] for r in rows),
                    len(rows),
                ),
                "votes_never_cast": sum(
                    r.get("voted.finalizeVote" if native_slow else "sent") is None for r in rows
                ),
                "missed_at_seconds": [
                    round(r["certificate"] - begin, 1)
                    for r in rows
                    if not r["in_time"]
                ],
                "native_certificates_with_slow_signature": share(
                    sum(any(b[position] == "V" for _, b in r["native"]) for r in certified),
                    len(certified),
                ),
                "certified_blocks_per_second": round(len(rows) / (end - begin), 2),
                "validated_within_50_ms_of_certificate": share(
                    sum(
                        r.get("validationFinished") is not None
                        and r["validationFinished"] - r["certificate"] < 0.05
                        for r in rows
                    ),
                    len(rows),
                ),
                "received_to_validation_started": quantiles(
                    gap("candidateReceived", "validationStarted")
                ),
                "received_to_validated": quantiles(gap("candidateReceived", "validationFinished")),
                "received_to_certificate": quantiles(gap("candidateReceived", "certificate")),
                "certificate_to_finalize_vote_sent": quantiles(
                    [r["sent"] - r["certificate"] for r in rows if r.get("sent")]
                ),
                "certificate_to_accepted": quantiles(gap("certificate", "blockAccepted")),
            }
        )
    series = record["masterchain_heights"]
    lag = lambda span: [
        max(value for i, value in enumerate(h) if i != slow) - h[slow]
        for t, h in series
        if span[0] <= t <= span[1] and None not in h
    ]
    result["masterchain_lag_measure"] = lag(record["window"]["measure"])
    result["masterchain_lag_recover"] = lag(record["window"]["recover"])
    result["rust_exit_codes"] = record["rust_exit_codes"]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    start = commands.add_parser("run")
    start.add_argument("--snapshot", type=Path, required=True)
    start.add_argument("--rust-node", type=Path)
    start.add_argument("--validator-preparer", type=Path)
    start.add_argument("--rust-revision")
    start.add_argument("--output", type=Path, required=True)
    start.add_argument("--delay-ms", type=int, required=True)
    start.add_argument(
        "--scope",
        choices=("all", "state", *DISK_SCOPES),
        default="all",
        help="all: every synchronization of the node database that has something to write; "
        "state: one state commit per block; disk: every file, directory and database that "
        "has something to write; disk-every: each call, also with nothing to write",
    )
    start.add_argument(
        "--latency-ms",
        type=int,
        choices=range(501),
        metavar="0..500",
        default=0,
        help="one-way network delay between all members; without it a vote races a "
        "certificate that needs no network time at all",
    )
    start.add_argument("--rust-count", type=int, choices=range(5), default=1)
    start.add_argument("--seconds", type=float, default=65)
    start.add_argument("--recovery-seconds", type=float, default=30)
    start.add_argument("--start-height", type=int, default=5)
    start.add_argument("--start-timeout", type=float, default=120)
    start.add_argument("--base-port", type=int, default=55700)
    start.add_argument(
        "--genesis-profile",
        type=Path,
        default=Path(__file__).with_name("testnet-v17-mixed-suites.json"),
    )
    report = commands.add_parser("analyze")
    report.add_argument("run", type=Path)
    args = parser.parse_args()
    if args.command == "analyze":
        print(json.dumps(analyze(args.run.resolve()), indent=2))
        return
    # The shared preparation step opens the light-client port on request only.
    args.verify_workchain = args.verify_certificates = False
    args.state_ttl = None
    names = ["snapshot", "genesis_profile", "output"]
    if args.rust_count:
        names += ["rust_node", "validator_preparer"]
        if not (args.rust_node and args.validator_preparer and args.rust_revision):
            parser.error("Rust members need --rust-node, --validator-preparer and --rust-revision")
    elif args.scope not in DISK_SCOPES:
        parser.error("A native slow member needs --scope disk or disk-every")
    for name in names:
        setattr(args, name, getattr(args, name).resolve())
    if args.rust_count:
        require_rust_revision(args.rust_node, args.rust_revision)
    args.output.mkdir(parents=True)
    if args.latency_ms:
        add_latency(args.latency_ms)
    asyncio.run(run(args, args.output))


if __name__ == "__main__":
    main()
