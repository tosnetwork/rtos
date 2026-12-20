#!/usr/bin/env python3
# Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
"""Client switch drill: one validator moves from the C++ node to RTOS and back
in the middle of a running mixed network, carrying its signing safety state
by the signing fence, never by copying a journal.

Steps:

1. A four-member committee starts: members 0 and 1 on the C++ node, members
   2 and 3 on RTOS. The workchain catchain lifetime is short, so workchain
   sessions rotate within the drill; masterchain sessions keep the Genesis
   default lifetime (`--mc-lifetime` changes it).
2. C++ member K is stopped. The highest catchain of every shard is read from
   an RTOS peer's log after the stop.
3. Member K's identity is prepared on a fresh RTOS node. `--check-config`
   passes. `ops/signing_fence.py write` fences the observed catchains (margin
   2, as the reference node's own fence), and `--check-config` shows the
   fence. The RTOS node starts.
4. RTOS member K refuses every session at or below the fence. It signs in a
   later session (a signing anchor advances), and the network keeps making
   masterchain blocks.
5. RTOS member K is stopped. `prove-stopped` reports that no process holds its
   configs directory. The C++ member's old signing ledgers are moved aside
   (never deleted), and the C++ member restarts on its old database. It goes
   through its unknown-history fence, then signs again (its new ledger logs
   records).
6. No node logs misbehavior at any point.

`--no-fence` is the red control. It skips step 3's fence, and the drill then
shows that RTOS member K opened a signing journal for a session at or below
the observed catchain: a session in which the C++ member may already have
signed.

Collected into the output directory: the node directories and logs of the
network and `drill.json`, holding each step's observations. Nothing else
is collected, and nothing is sent anywhere.

Report template (`drill.json`): status, member, fence, observed catchains,
the per-phase observations (sessions refused by the fence, signing anchors,
masterchain heights, C++ ledger records) and misbehavior counts.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import mixed_matrix as mm

HERE = Path(__file__).resolve().parent
FENCE_TOOL = HERE.parent.parent / "ops" / "signing_fence.py"
SESSION_CREATED = re.compile(
    r"SESSION_LIFECYCLE: created shard=(-?\d+):([0-9a-fA-F]{16}) cc_seqno=(\d+)"
)
FENCE_REFUSAL = re.compile(
    r"signing fence: session (-?\d+):([0-9a-fA-F]{16}) catchain (\d+) is not after"
)
CPP_SESSION = re.compile(
    r"signing ledger: session ([0-9A-F]{64}) of \((-?\d+),([0-9a-f]{16})\) catchain (\d+)"
)
MISBEHAVIOR = re.compile(r"MISBEHAVIOR DETECTED|MISBEHAVIOR from source_idx")


async def command(*argv) -> subprocess.CompletedProcess:
    process = await asyncio.create_subprocess_exec(
        *map(str, argv), stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    out, err = await asyncio.wait_for(process.communicate(), 120)
    return subprocess.CompletedProcess(argv, process.returncode, out.decode(), err.decode())


async def fence_tool(*argv) -> subprocess.CompletedProcess:
    return await command(sys.executable, FENCE_TOOL, *argv)


async def check_config(rust_node: Path, configs: Path) -> subprocess.CompletedProcess:
    return await command(
        rust_node, "--configs", configs, "--zerostate", configs / "zero", "--check-config"
    )


def log_text(path: Path) -> str:
    return path.read_text(errors="replace") if path.exists() else ""


def observed_catchains(text: str) -> dict[tuple[int, str], int]:
    highest: dict[tuple[int, str], int] = {}
    for match in SESSION_CREATED.finditer(text):
        key = (int(match.group(1)), match.group(2).lower())
        highest[key] = max(highest.get(key, 0), int(match.group(3)))
    return highest


def anchors(configs: Path) -> dict[str, int]:
    result = {}
    for path in sorted((configs / "pq-signing-anchors").glob("*.anchor")):
        result[path.name] = int(json.loads(path.read_bytes())["sequence"])
    return result


def masterchain_seqno(endpoint: str) -> int | None:
    try:
        return int(mm.rpc(endpoint, "getMasterchainInfo")["last"]["seqno"])
    except (RuntimeError, OSError, KeyError, TypeError, ValueError):
        # An endpoint that is not up yet reads as unknown.
        return None


def ledger_logs(db: Path) -> dict[str, int]:
    """Byte size of every per-session C++ signing log, by session id."""
    sizes = {}
    for directory in (db / "consensus").glob("signing-ledger*"):
        for log in directory.glob("log.*"):
            sizes[log.name.removeprefix("log.")] = log.stat().st_size
    return sizes


def ledger_bytes(db: Path) -> int:
    return sum(ledger_logs(db).values())


def cpp_signed_sessions(db: Path, text: str) -> list[tuple[int, str, int]]:
    """(workchain, shard, catchain) of every session the C++ node's current
    ledger holds signed records for, named by its own log."""
    names = {
        m.group(1): (int(m.group(2)), m.group(3), int(m.group(4)))
        for m in CPP_SESSION.finditer(text)
    }
    signed = []
    for session, size in ledger_logs(db).items():
        if size == 0:
            continue
        if session not in names:
            raise RuntimeError(f"C++ ledger holds session {session} its log never named")
        signed.append(names[session])
    return sorted(signed)


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def provenance(args) -> dict:
    """The C++ snapshot, RTOS binaries and profile this run used. A snapshot
    built from another revision than the profile names is refused."""
    manifest = json.loads((args.snapshot / "manifest.json").read_text())
    profile = json.loads(args.genesis_profile.read_text())
    if manifest["cpp_source_commit"] != profile["cpp_revision"]:
        raise RuntimeError(
            f"snapshot revision {manifest['cpp_source_commit']} differs from the profile's "
            f"cpp_revision {profile['cpp_revision']}"
        )
    return {
        "cpp_source_commit": manifest["cpp_source_commit"],
        "cpp_binaries": manifest["binaries"],
        "rust_node_sha256": file_sha256(args.rust_node),
        "validator_preparer_sha256": file_sha256(args.validator_preparer),
        "genesis_profile_sha256": file_sha256(args.genesis_profile),
        "drill_sha256": file_sha256(Path(__file__)),
    }


def misbehavior(root: Path) -> dict[str, int]:
    counts = {}
    for path in root.rglob("*"):
        # RTOS logs are node.log; a C++ node's main log is the file `log`.
        if path.is_file() and path.name in ("node.log", "log"):
            hits = len(MISBEHAVIOR.findall(log_text(path)))
            if hits:
                counts[str(path.relative_to(root))] = hits
    return counts


async def wait_for(condition, timeout: float, what: str, interval: float = 2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = condition()
        if value:
            return value
        await asyncio.sleep(interval)
    raise RuntimeError(f"timed out after {timeout:.0f} s waiting for {what}")


async def run(args, root: Path, report: dict) -> dict:
    sys.path.insert(0, str(args.snapshot / "source/test/tostester/src"))
    from nacl.signing import SigningKey
    from tosapi import tos_api
    from tostester.install import Install
    from tostester.key import Key
    from tostester.network import Network, StartOptions, _write_model

    report.update({
        "member": args.member,
        "fence": not args.no_fence,
        "provenance": provenance(args),
        "phases": {},
    })
    tcp_used = udp_used = set()
    network_dir = root / "network"
    network_dir.mkdir()
    rust_nodes = []
    async with Network(
        Install(args.snapshot / "build", args.snapshot / "source"),
        network_dir,
        base_port=args.base_port,
    ) as network:
        profile = json.loads(args.genesis_profile.read_text())
        member_count = mm.matrix_committee_size(profile, 2)
        if member_count != 4 or profile.get("validator_weights") is not None:
            raise RuntimeError("the drill needs four equally weighted members")
        mm.configure_auth_namespace(network.config, profile)
        network.config.shard_validators = profile["shard_validators"]
        if args.mc_lifetime is not None:
            network.config.mc_valgroup_lifetime = args.mc_lifetime
        network.config.shard_valgroup_lifetime = args.shard_lifetime
        network.config.global_id = profile["global_id"]
        network.config.global_version = profile["global_version"]
        suites = profile.get("validator_consensus_algorithms")
        if suites is not None:
            suite_bits = {1: 1, 5: 4, 6: 2}
            network.config.pq_consensus_suites = sum({suite_bits[s] for s in suites})
        network.config.enable_config_voting = profile.get("config_voting", False)
        network.config.genesis_time = profile["genesis_time"]
        network.config.genesis_wallet_seed = hashlib.sha256(
            profile["genesis_wallet_seed_label"].encode()
        ).digest()
        network.config.bootstrap_validator_set_valid_for = profile[
            "bootstrap_validator_set_valid_for"
        ]
        for key, value in mm.genesis_economics(profile).items():
            setattr(network.config, key, value)
        for consensus in [network.config.mc_consensus, network.config.shard_consensus]:
            for key, value in profile["consensus"].items():
                setattr(consensus, key, value)
        dht = network.create_dht_node()
        members = []
        for i in range(member_count):
            transport = Key(
                SigningKey(hashlib.sha256(f"n6-validator-transport-{i}".encode()).digest())
            )
            node = network.create_full_node(validator_key=transport)
            suite_option = {} if suites is None else {"algorithm_id": suites[i]}
            node.make_initial_pq_validator(
                hashlib.sha256(f"n6-validator-id-{i}".encode()).digest(),
                hashlib.sha256(f"n6-validator-seed-{i}".encode()).digest(),
                **suite_option,
            )
            node.announce_to(dht)
            members.append(node)
        network._get_or_generate_zerostate()
        await dht.run(StartOptions(threads=1, verbosity=3))
        cpp_options = {}
        endpoints = {}
        for i in (0, 1):
            address = f"127.0.0.1:{mm.reserve_port(socket.SOCK_STREAM, tcp_used)}"
            options = StartOptions(
                threads=2,
                verbosity=3,
                args=["--json-rpc-address", address, *mm.state_ttl_args(args), "--skip-key-sync"],
            )
            await members[i].run(options)
            cpp_options[i] = options
            endpoints[f"cpp-{i}"] = f"http://{address}/jsonRPC"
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
        try:
            for i in (2, 3):
                directory = root / f"rust-{i}"
                address, _ = await mm.prepare_rust(
                    args, directory, i, network, global_config, tcp_used, udp_used
                )
                process, ticks = await mm.launch_rust(args, directory, i)
                rust_nodes.append({"index": i, "directory": directory, "process": process,
                                   "start_ticks": ticks})
                endpoints[f"rust-{i}"] = f"http://{address}/jsonRPC"
            peer_log = root / "rust-2" / "node.log"
            peer = endpoints["rust-2"]

            # Phase 1: the committee runs and sessions rotate.
            start = await wait_for(lambda: masterchain_seqno(peer), args.timeout,
                                   "the first masterchain block at an RTOS peer")
            await wait_for(
                lambda: any(cc >= 2 for cc in observed_catchains(log_text(peer_log)).values()),
                args.timeout, "a rotated session at an RTOS peer",
            )
            report["phases"]["committee"] = {
                "masterchain_seqno_first": start,
                "masterchain_seqno": masterchain_seqno(peer),
                "catchains": {f"{wc}:{s}": cc
                              for (wc, s), cc in observed_catchains(log_text(peer_log)).items()},
            }

            # Phase 2: stop C++ member K, then read the catchains.
            k = args.member
            cpp_k = members[k]
            cpp_db = cpp_k.directory
            await cpp_k.stop()
            stopped_at = time.time()
            await asyncio.sleep(args.settle)
            observed = observed_catchains(log_text(peer_log))
            report["phases"]["cpp_stopped"] = {
                "at": stopped_at,
                "cpp_ledger_bytes": ledger_bytes(cpp_db),
                "observed": {f"{wc}:{s}": cc for (wc, s), cc in observed.items()},
            }

            # Phase 3: prepare RTOS member K and fence it.
            rust_k = root / f"rust-{k}"
            address, prepared = await mm.prepare_rust(
                args, rust_k, k, network, global_config, tcp_used, udp_used
            )
            endpoints[f"rust-{k}"] = f"http://{address}/jsonRPC"
            check = await check_config(args.rust_node, rust_k)
            if check.returncode != 0:
                raise RuntimeError(f"--check-config refused member {k}: {check.stderr}")
            validator = prepared["validator_id"]
            fence = None
            if not args.no_fence:
                observed_args = []
                for (wc, s), cc in observed.items():
                    observed_args += ["--observed", f"{wc}:{s}:{cc}"]
                written = await fence_tool(
                    "write", "--configs", rust_k, "--validator", validator, *observed_args
                )
                if written.returncode != 0:
                    raise RuntimeError(f"fence write refused: {written.stderr}")
                fence = json.loads((await fence_tool("show", "--configs", rust_k)).stdout)
                check = await check_config(args.rust_node, rust_k)
                if check.returncode != 0 or "signing fence: " not in check.stdout:
                    raise RuntimeError(f"--check-config does not show the fence: {check}")
            report["phases"]["rtos_prepared"] = {
                "check_config": check.stdout.strip(),
                "fence": fence,
            }
            process, ticks = await mm.launch_rust(args, rust_k, k)
            rust_node_k = {"index": k, "directory": rust_k, "process": process,
                           "start_ticks": ticks}
            rust_nodes.append(rust_node_k)
            rust_k_log = rust_k / "node.log"

            # Phase 4: RTOS member K signs only after the fence.
            fenced_limit = {(e["workchain"], e["shard"]): e["catchain_seqno"]
                            for e in (fence or {}).get("shards", [])}
            def signed_after_fence():
                signed = {name: seq for name, seq in anchors(rust_k).items() if seq > 0}
                return signed or None
            signed = await wait_for(signed_after_fence, args.sign_timeout,
                                    "RTOS member K to sign in a session")
            before = masterchain_seqno(peer)
            await asyncio.sleep(args.settle)
            after = masterchain_seqno(peer)
            # Read the log after the settle: every session created by now
            # has met its fence.
            k_text = log_text(rust_k_log)
            refused = sorted({(int(m.group(1)), m.group(2).lower(), int(m.group(3)))
                              for m in FENCE_REFUSAL.finditer(k_text)})
            created = sorted({(int(m.group(1)), m.group(2).lower(), int(m.group(3)))
                              for m in SESSION_CREATED.finditer(k_text)})
            # Sessions K holds a journal for: created and never refused.
            refused_keys = {(wc, s, cc) for wc, s, cc in refused}
            journaled = [c for c in created if c not in refused_keys]
            violations = [
                c for c in journaled
                if c[2] <= observed.get((c[0], c[1]), -1)
            ]
            report["phases"]["rtos_signing"] = {
                "anchors_signed": signed,
                "sessions_refused_by_fence": refused,
                "sessions_created": created,
                "sessions_with_journal": journaled,
                "journal_sessions_at_or_below_observed": violations,
                "fenced_limit": {f"{wc}:{s}": cc for (wc, s), cc in fenced_limit.items()},
                "masterchain_progress": [before, after],
            }
            if args.no_fence:
                report["status"] = (
                    "red_control_signed_in_an_unknown_history_session" if violations
                    else "red_control_did_not_reproduce"
                )
                return report
            if violations:
                raise RuntimeError(f"RTOS member K journaled fenced sessions: {violations}")
            if not refused:
                raise RuntimeError("RTOS member K never met the fence")
            if before is None or after is None or after <= before:
                raise RuntimeError(f"the masterchain stalled: {before} -> {after}")

            # Phase 5: back to C++.
            code = await mm.stop_rust(rust_node_k)
            rust_nodes.remove(rust_node_k)
            proof = await fence_tool("prove-stopped", "--configs", rust_k, "--window", "5")
            if proof.returncode != 0:
                raise RuntimeError(f"RTOS member K not proven stopped: {proof.stdout}")
            aside = root / f"cpp-{k}-retired-signing-ledgers"
            aside.mkdir()
            moved = []
            for directory in sorted((cpp_db / "consensus").glob("signing-ledger*")):
                target = aside / directory.name
                directory.rename(target)
                moved.append(directory.name)
            bytes_before = ledger_bytes(cpp_db)
            await cpp_k.run(cpp_options[k])

            def cpp_text():
                # The C++ node's main log is the file `log` in its database root.
                return log_text(cpp_db / "log")

            await wait_for(
                lambda: "unknown history fenced at" in cpp_text(), args.sign_timeout,
                "the C++ member to fix its unknown-history fence",
            )
            await wait_for(lambda: ledger_bytes(cpp_db) > bytes_before, args.sign_timeout,
                           "the C++ member to sign again")
            # Every session the returned C++ member signs in lies above every
            # session RTOS member K held a journal for on the same shard.
            cpp_signed = cpp_signed_sessions(cpp_db, cpp_text())
            overlaps = [
                (session, rtos)
                for session in cpp_signed
                for rtos in journaled
                if session[:2] == rtos[:2] and session[2] <= rtos[2]
            ]
            if not cpp_signed:
                raise RuntimeError("the C++ member's new ledger names no signed session")
            if overlaps:
                raise RuntimeError(f"C++ signed at or below an RTOS session: {overlaps}")
            report["phases"]["back_to_cpp"] = {
                "rtos_stop_exit": code,
                "prove_stopped": json.loads(proof.stdout),
                "ledgers_moved_aside": moved,
                "cpp_ledger_bytes": ledger_bytes(cpp_db),
                "cpp_signed_sessions": cpp_signed,
                "rtos_journal_sessions": journaled,
                "cpp_fence_lines": [l for l in cpp_text().splitlines()
                                    if "signing ledger" in l][:20],
                "masterchain_seqno": masterchain_seqno(peer),
            }
            counts = misbehavior(root)
            report["misbehavior"] = counts
            if counts:
                raise RuntimeError(f"misbehavior was logged: {counts}")
            report["status"] = "switched_cpp_to_rtos_and_back_without_equivocation"
            return report
        finally:
            for node in rust_nodes:
                await mm.stop_rust(node)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--rust-node", type=Path, required=True)
    parser.add_argument("--validator-preparer", type=Path, required=True)
    parser.add_argument("--genesis-profile", type=Path,
                        default=HERE / "testnet-v17-mixed-suites.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--base-port", type=int, default=56900)
    parser.add_argument("--member", type=int, choices=(0, 1), default=1)
    parser.add_argument("--mc-lifetime", type=int, default=None,
                        help="masterchain catchain lifetime; by default the Genesis "
                        "default, so masterchain sessions do not rotate")
    parser.add_argument("--shard-lifetime", type=int, default=60)
    parser.add_argument("--state-ttl", type=int, default=300)
    parser.add_argument("--timeout", type=float, default=300)
    parser.add_argument("--sign-timeout", type=float, default=900)
    parser.add_argument("--settle", type=float, default=20)
    parser.add_argument("--no-fence", action="store_true",
                        help="red control: start RTOS member K without a fence")
    args = parser.parse_args()
    args.snapshot = args.snapshot.resolve()
    args.rust_node = args.rust_node.resolve()
    args.validator_preparer = args.validator_preparer.resolve()
    args.genesis_profile = args.genesis_profile.resolve()
    # prepare_rust reads these options of the matrix.
    args.verify_workchain = args.verify_certificates = False
    args.output.mkdir(parents=True)
    root = args.output.resolve()
    report: dict = {}
    try:
        asyncio.run(run(args, root, report))
    except (RuntimeError, OSError, TimeoutError, ValueError, KeyError) as error:
        # Keep every phase observed before the failure.
        report.update({"status": "failed", "error": f"{type(error).__name__}: {error}"})
        (root / "drill.json").write_text(
            json.dumps(report, indent=1, sort_keys=True, default=str) + "\n"
        )
        print(json.dumps(report, indent=1, default=str))
        return 1
    (root / "drill.json").write_text(json.dumps(report, indent=1, sort_keys=True,
                                                default=str) + "\n")
    print(json.dumps(report, indent=1, default=str))
    return 0 if report["status"].startswith(("switched", "red_control_signed")) else 1


if __name__ == "__main__":
    sys.exit(main())
