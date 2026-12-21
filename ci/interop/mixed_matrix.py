#!/usr/bin/env python3
"""Require every active validator to create a block accepted by the mixed network."""

import argparse
import asyncio
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from binary_identity import require_rust_revision
from cpp_baseline import (
    V17_CPP_REVISIONS,
    configure_auth_namespace,
    require_cpp_baseline,
)
from quorum_profile import (
    check_committee_weights,
    install_matrix_weights,
    matrix_committee_size,
    matrix_threshold_plan,
    matrix_weights,
    private_observer_plan,
    quorum_threshold,
)

# Genesis economics a profile may name. The local TOS network's governance
# parameters (stake limits, election timing, block rewards, deployment gas and
# forwarding prices, punishment schedule, catchain lifetimes) are the native
# validator-economics Stage A profile with a 600 s elected set opened 300 s
# early. Its masterchain wallet holds 10^9 TOS.
GENESIS_ECONOMICS = {
    "cpp-local-test-default": {},
    "local-network-v17": {
        "deployment_fee_schedule": True,
        "validator_economics_profile": True,
        "validator_election_stage_a_profile": True,
        "validator_election_stage_a_elected_for": 600,
        "validator_election_stage_a_start_before": 300,
        "validator_election_experiment_faucet_balance_nanotos": 10**18,
    },
}


def genesis_economics(profile):
    economics = GENESIS_ECONOMICS.get(profile.get("economics"))
    if economics is None:
        raise RuntimeError(
            "This fixture requires one of the declared Genesis economics: "
            + ", ".join(sorted(GENESIS_ECONOMICS))
        )
    if economics and (
        profile.get("global_id") != 3
        or profile.get("global_version") != 17
        or len(profile.get("validator_weights", {})) != 4
    ):
        raise RuntimeError(
            "Local-network economics need a four-member global ID 3 v17 Genesis"
        )
    return economics


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def identity(block):
    return (
        int(block["workchain"]),
        int(block["shard"]),
        int(block["seqno"]),
        block["root_hash"],
        block["file_hash"],
    )


def rpc(url, method, params=None):
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    ).encode()
    request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            value = json.load(response)
    except urllib.error.HTTPError as error:
        # Preserve the node's reason and exact requested height. A bare HTTP
        # status cannot distinguish unavailable proof data from invalid data.
        with error:
            raw = error.read(64 * 1024 + 1)
        detail = raw[: 64 * 1024].decode("utf-8", errors="replace")
        if len(raw) > 64 * 1024:
            detail += " [response truncated]"
        raise RuntimeError(
            f"RPC {method} params={params or {}} HTTP {error.code}: {detail}"
        ) from error
    if "error" in value:
        raise RuntimeError(f"RPC {method} params={params or {}}: {value['error']}")
    return value["result"]


def reserve_port(kind, used):
    # Stay below the kernel's automatic client-port pool. Closing an ephemeral
    # reservation before offline preparation lets unrelated outgoing traffic
    # claim it before the validator's listener starts.
    ephemeral_low = int(
        Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()[0]
    )
    for port in range(20000, min(ephemeral_low, 32768)):
        if port in used:
            continue
        try:
            # ADNL uses its UDP port for a TCP listener too. Check both
            # transports and share one reservation set across all listeners.
            for probe_kind in [
                kind,
                socket.SOCK_STREAM if kind == socket.SOCK_DGRAM else socket.SOCK_DGRAM,
            ]:
                with socket.socket(socket.AF_INET, probe_kind) as sock:
                    sock.bind(("0.0.0.0", port))
        except OSError:
            continue
        used.add(port)
        return port
    raise RuntimeError(
        "No free fixture listener port below the automatic client-port pool"
    )


async def child_checked(command, log_path, cwd=None):
    with log_path.open("w") as log:
        process = await asyncio.create_subprocess_exec(
            *map(str, command), stdout=log, stderr=log, cwd=cwd
        )
        try:
            code = await asyncio.wait_for(process.wait(), 60)
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
    if code:
        raise RuntimeError(f"Program exited {code}; see {log_path}")


def adversary_environment(args, root, member):
    """Adversary and slow-verification members read their own test control."""
    plan = getattr(args, "adversary_matrix", None)
    if plan is None or member not in (plan["adversary_member"], plan["slow_member"]):
        return {}
    from adversary_fixture import prepare_control

    return prepare_control(root, member)


def state_ttl_args(args):
    """The same state TTL for both implementations; default retention without it."""
    ttl = getattr(args, "state_ttl", None)
    return [] if ttl is None else ["--state-ttl", str(ttl)]


async def launch_rust(args, directory, i, restart=False, extra_env=None):
    """Start a prepared Rust member. A restart appends to its log, after a
    mark the observer receipt splits on, and reuses its database."""
    log = (directory / "node.log").open("a" if restart else "w")
    try:
        if restart:
            from private_observer import RESTART_MARK

            log.write(f"{RESTART_MARK}{i}\n")
            log.flush()
        process = await asyncio.create_subprocess_exec(
            str(args.rust_node),
            "--configs",
            str(directory),
            "--zerostate",
            str(directory / "zero"),
            "--initial-sync-disabled",
            *state_ttl_args(args),
            cwd=directory,
            stdout=log,
            stderr=log,
            env={**os.environ, "TOKIO_WORKER_THREADS": "2", **(extra_env or {})},
            start_new_session=True,
        )
    finally:
        log.close()
    try:
        start_ticks = Path(f"/proc/{process.pid}/stat").read_text().split()[21]
    except FileNotFoundError:
        await process.wait()
        raise RuntimeError(
            f"Rust {i} exited {process.returncode} during startup; see its node.log"
        )
    return process, start_ticks


async def restart_observer(args, node):
    """Stop a Rust observer by the stop signal and start it again on the
    same database and configuration."""
    code = await stop_rust(node)
    if code != 0:
        raise RuntimeError(f"Rust {node['index']} stopped with {code} before its restart")
    node["process"], node["start_ticks"] = await launch_rust(
        args, node["directory"], node["index"], restart=True
    )
    node["restarted"] = time.monotonic()


async def stop_rust(node):
    process = node["process"]
    if process.returncode is None:
        try:
            process.terminate()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(process.wait(), 20)
        except TimeoutError:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.wait()
    # The node ends by the stop signal itself, as the reference engine does.
    if process.returncode == -signal.SIGTERM:
        return 0
    return process.returncode


def block_text(block_id):
    return (
        f"({block_id['workchain']},{int(block_id['shard']) & ((1 << 64) - 1):016x},"
        f"{block_id['seqno']}):{base64.b64decode(block_id['root_hash']).hex()}:"
        f"{base64.b64decode(block_id['file_hash']).hex()}"
    )


async def cpp_block(snapshot, node, block_id, directory):
    """Read native bytes without adding a Rust participant to the C++ control."""
    config = directory / "lite-client.json"
    config.write_text(node.liteserver_config.to_json())
    data = directory / "lite-data"
    data.mkdir()
    await child_checked(
        [
            snapshot / "build/lite-client/lite-client",
            "-C",
            config,
            "-r",
            "-D",
            data,
            "-t",
            "15",
            "-c",
            "getblock " + block_text(block_id),
        ],
        directory / "lite-client.log",
    )
    expected = base64.b64decode(block_id["file_hash"]).hex()
    matches = [p for p in data.rglob("*") if p.is_file() and digest(p) == expected]
    if len(matches) != 1:
        raise RuntimeError(
            "Native LiteServer did not retain exactly one matching block body"
        )
    return {"id": block_id, "boc": base64.b64encode(matches[0].read_bytes()).decode()}


async def cpp_certificate(snapshot, node, zero, target, directory):
    config = directory / "proof-client.json"
    config.write_text(node.liteserver_config.to_json())
    command = (
        "saveblkproofchain finality " + block_text(zero) + " " + block_text(target)
    )
    await child_checked(
        [
            snapshot / "build/lite-client/lite-client",
            "-C",
            config,
            "-r",
            "-t",
            "20",
            "-c",
            command,
        ],
        directory / "proof-client.log",
        cwd=directory,
    )
    return retained_cpp_certificate(directory, target)


def retained_cpp_certificate(directory, target):
    # The native client can return exit 0 after logging capture rejection.
    # Its exact-target completion receipt is mandatory; partial raw responses
    # alone do not mean that the requested proof was exported successfully.
    responses = sorted(directory.glob("finality-*.response.tl"))
    if not responses:
        raise RuntimeError(
            "Native C++ LiteServer did not export finality proof responses"
        )
    complete = directory / "finality.complete"
    expected = (
        f"Z01_CHAIN_CAPTURE_OK segments={len(responses)} target={block_text(target)}"
    )
    if (
        not complete.is_file()
        or complete.read_text().strip().upper() != expected.upper()
        or {p.name for p in responses}
        != {f"finality-{i}.response.tl" for i in range(len(responses))}
    ):
        raise RuntimeError(
            "Native C++ finality capture lacks an exact-target completion receipt"
        )
    return {
        "kind": "cpp_lite",
        "name": "cpp-0",
        "capture_receipt": complete.read_text().strip(),
        "responses": [
            base64.b64encode(path.read_bytes()).decode() for path in responses
        ],
    }


class NativeStateNotReady(RuntimeError):
    """The native peer explicitly reported local state/dependencies unavailable."""


def native_state_not_ready(log):
    clean = re.sub(r"\x1b\[[0-9;]*m", "", log)
    errors = re.findall(r"liteserver error: \[Error : (-?\d+) : ([^\r\n]+)", clean)

    def known(code, message):
        # Pinned C++ common/errorcode.h: notready=651. The existing Rust
        # ancestor-restoration miss currently has the narrower legacy 500 form.
        return int(code) == 651 or (
            int(code) == 500
            and (
                message.startswith(
                    (
                        "LITE_SERVER_NOTREADY:",
                        "LITE_SERVER_UNKNOWN: Cannot load handle for (",
                    )
                )
            )
        )

    return bool(errors) and all(known(code, message) for code, message in errors)


async def native_state(snapshot, config, name, block_id, directory):
    """Use the same pinned native client for C++ and Rust full-state responses."""
    directory.mkdir()
    config_path = directory / "lite-client.json"
    config_path.write_text(config.to_json())
    data = directory / "data"
    data.mkdir()
    try:
        await child_checked(
            [
                snapshot / "build/lite-client/lite-client",
                "-C",
                config_path,
                "-r",
                "-D",
                data,
                "-t",
                "15",
                "-c",
                "getstate " + block_text(block_id),
            ],
            directory / "client.log",
        )
    except RuntimeError as error:
        if (
            str(error).startswith("Program exited 1; see ")
            and (directory / "client.log").is_file()
            and native_state_not_ready((directory / "client.log").read_text())
        ):
            raise NativeStateNotReady(str(error)) from error
        raise
    # The native client also saves its startup masterchain block. Select the
    # state receipt for the requested full identity instead of counting files.
    log = re.sub(r"\x1b\[[0-9;]*m", "", (directory / "client.log").read_text())
    receipts = re.findall(
        r"obtained (\d+) state bytes for block "
        + re.escape(block_text(block_id))
        + r".*?(\d+) bytes saved into file ([^\r\n]+)",
        log,
        re.IGNORECASE | re.DOTALL,
    )
    if len(receipts) != 1:
        raise RuntimeError(
            f"{name} did not retain exactly one requested native full-state receipt"
        )
    obtained, saved, filename = receipts[0]
    body = Path(filename)
    if (
        not body.resolve().is_relative_to(data.resolve())
        or obtained != saved
        or body.stat().st_size != int(saved)
        or digest(body).upper() != body.stem.upper()
    ):
        raise RuntimeError(
            f"{name} native full-state receipt does not match its saved body"
        )
    return {
        "name": name,
        "id": block_id,
        "file_hash": base64.b64encode(bytes.fromhex(digest(body))).decode(),
        "boc": base64.b64encode(body.read_bytes()).decode(),
    }


async def prepare_rust(args, directory, i, network, global_config, tcp_used, udp_used):
    directory.mkdir()
    (directory / "zero").mkdir()
    for state in [network.zerostate.masterchain, network.zerostate.shardchain]:
        shutil.copyfile(
            state.file, directory / "zero" / (state.file_hash.hex() + ".boc")
        )
    shutil.copyfile(global_config, directory / "global.json")
    address = f"127.0.0.1:{reserve_port(socket.SOCK_STREAM, tcp_used)}"
    config = {
        "log_config_name": "node-log.yml",
        "ton_global_config_name": "global.json",
        "internal_db_path": str(directory / "node_db"),
        "ip_address": f"127.0.0.1:{reserve_port(socket.SOCK_DGRAM, udp_used)}",
        "ip_address_quic": f"127.0.0.1:{reserve_port(socket.SOCK_DGRAM, udp_used)}",
        "boot_from_zerostate": True,
        "restore_db": True,
        "archival_mode": None,
        "validation_countdown_mode": "except-zerostate",
        "json_rpc_server": {"address": address},
    }
    if args.verify_workchain or args.verify_certificates:
        config["lite_server_port"] = reserve_port(socket.SOCK_STREAM, tcp_used)
    write(directory / "default_config.json", config)
    # The adversary matrix times each Rust certificate verdict against the
    # native logs in a separate timestamped file; node.log keeps its format.
    verdicts = (
        "  verdicts:\n    kind: file\n"
        f"    path: {directory.resolve() / 'verdicts.log'}\n"
        "    encoder:\n      pattern: '{d(%Y-%m-%d %H:%M:%S%.6f)} {m}{n}'\n"
        if getattr(args, "adversary_matrix", None) is not None
        else ""
    )
    # Every Rust node records two-step first hops: the relays it chose as an
    # origin and the first hops it received from origins.
    loggers = ["  overlay_twostep:\n    level: debug\n"]
    if getattr(args, "ext_sizes", None) is not None:
        # Each external message names its hash when it enters the pool.
        loggers.append("  ext_messages:\n    level: debug\n")
    diagnostic_members = getattr(args, "diagnostic_rust_member", None) or []
    if (
        getattr(args, "finality_diagnostics", False) and i == args.interrupt_rust_member
    ) or i in diagnostic_members:
        loggers += [
            "  simplex::consensus_controller:\n    level: trace\n",
            "  simplex::candidate_controller:\n    level: trace\n",
            "  simplex::receiver:\n    level: debug\n",
            "  simplex::finality_delivery:\n    level: debug\n",
            "  simplex_resolver:\n    level: debug\n",
            "  rtos::publication_worker:\n    level: debug\n",
            "  rtos::network::full_node_overlays:\n    level: debug\n",
            "  rtos::network::overlay_client:\n    level: debug\n",
            "  overlay:\n    level: debug\n",
            "  dht:\n    level: debug\n",
            "  validator:\n    level: debug\n",
            "  rtos::full_node::apply_block:\n    level: debug\n",
        ]
    elif getattr(args, "adversary_matrix", None) is not None:
        # Own votes name session, kind and slot; certificate verdicts are logged.
        loggers += [
            "  simplex::session_processor:\n    level: trace\n",
            "  simplex::consensus_controller:\n    level: debug\n"
            "    appenders: [verdicts]\n    additive: true\n",
        ]
    elif getattr(args, "role_matrix", None) is not None:
        # Each own vote broadcast names its session, kind and slot.
        loggers.append("  simplex::session_processor:\n    level: trace\n")
    elif getattr(args, "weighted_group", None) is not None:
        # Own votes name the candidate hash; own empty candidates are logged.
        loggers += [
            "  simplex::session_processor:\n    level: trace\n",
            "  simplex::collation_controller:\n    level: debug\n",
        ]
    elif getattr(args, "private_observer", None) is not None:
        loggers += [
            "  plumtree:\n    level: debug\n",
            "  simplex::receiver:\n    level: trace\n",
        ]
    elif getattr(args, "protocol_entry", None) is not None:
        # Each candidate a block-sync observer caches names its block.
        loggers.append("  block_sync_observer:\n    level: trace\n")
    if getattr(args, "plumtree_diagnostics", False) and not any(
        logger.startswith("  plumtree:") for logger in loggers
    ):
        # Each Plumtree push names its destination; each accepted part names
        # its path (push or repair), sender and age.
        loggers.append("  plumtree:\n    level: debug\n")
    (directory / "node-log.yml").write_text(
        "appenders:\n  console:\n    kind: console\n    encoder:\n      pattern: '{m}{n}'\n"
        + verdicts
        + "root:\n  level: info\n  appenders: [console]\n"
        "loggers:\n" + "".join(loggers)
    )
    command = [
        args.validator_preparer,
        "--configs",
        directory,
        "--global-config",
        directory / "global.json",
        "--zerostate",
        directory / "zero" / (network.zerostate.masterchain.file_hash.hex() + ".boc"),
        "--member",
        i,
    ]
    if getattr(args, "include_genesis_successor", False):
        command.append("--include-genesis-successor")
    expires = getattr(args, "isolated_signer_expiries", {}).get(i)
    if expires is not None:
        command += ["--signer-expire-at", expires]
    await child_checked(command, directory.parent / f"prepare-{directory.name}.log")
    prepared = json.loads((directory / "validator-prepared.json").read_text())
    if (
        prepared["public_test_member"] != i
        or prepared["validator_id"]
        != hashlib.sha256(f"n6-validator-id-{i}".encode()).hexdigest()
    ):
        raise RuntimeError("Prepared Rust identity differs from the reserved member")
    return address, prepared


def record_workchain_creator(
    wc_check,
    directory,
    anchor,
    expected_creators,
    rust_nodes,
    workchain_keys,
    workchain_creators,
    root,
):
    top = wc_check["block"]
    wc_creator = wc_check["created_by"]
    if wc_creator not in expected_creators:
        raise RuntimeError("Anchored workchain block has an unexpected creator")
    wc_language, wc_member = expected_creators[wc_creator]
    wc_evidence = {
        "member": wc_member,
        "language": wc_language,
        "block_check": wc_check,
        "masterchain_anchor": anchor,
        "sample_directory": str(directory),
    }
    if wc_language == "rust":
        node = next(node for node in rust_nodes if node["index"] == wc_member)
        text = (node["directory"] / "node.log").read_text(errors="replace")
        match = re.search(
            r"^\(0:8000000000000000, "
            + str(top["seqno"])
            + r"\): ValidatorGroup::on_generate_slot: .*Collation successful$",
            text,
            re.MULTILINE,
        )
        if not match:
            raise RuntimeError(
                "Rust workchain creator lacks successful local collation evidence"
            )
        wc_evidence["local_collation"] = match.group(0)
    workchain_keys.add(identity(top))
    workchain_creators.setdefault(wc_creator, wc_evidence)
    write(root / "workchain-creators.json", workchain_creators)


async def run(args, root, snapshot, artifacts):
    sys.path.insert(0, str(snapshot / "source/test/tostester/src"))
    from nacl.signing import SigningKey
    from tosapi import tos_api
    from tostester.install import Install
    from tostester.key import Key
    from tostester.network import Network, StartOptions, _write_model

    observer_plan = getattr(args, "private_observer", None)
    tcp_used = udp_used = set()
    network_dir = root / "network"
    network_dir.mkdir()
    rust_nodes = []
    cpp_nodes = []
    cpp_options = []
    endpoint_names, endpoints = [], []
    lite_configs = []
    async with Network(
        Install(snapshot / "build", snapshot / "source"),
        network_dir,
        base_port=args.base_port,
    ) as network:
        profile = json.loads(args.genesis_profile.read_text())
        member_count = matrix_committee_size(profile, args.cpp_count)
        expected_weights = matrix_weights(profile, args.cpp_count)
        configure_auth_namespace(network.config, profile)
        network.config.shard_validators = profile["shard_validators"]
        if profile.get("shard_valgroup_lifetime") is not None:
            network.config.shard_valgroup_lifetime = profile["shard_valgroup_lifetime"]
        network.config.global_id = profile["global_id"]
        network.config.global_version = profile["global_version"]
        suites = profile.get("validator_consensus_algorithms")
        if suites is not None:
            suite_bits = {1: 1, 5: 4, 6: 2}
            network.config.pq_consensus_suites = sum(
                {suite_bits[suite] for suite in suites}
            )
        config_voting = profile.get("config_voting", False)
        if type(config_voting) is not bool:
            raise RuntimeError("config_voting must be an explicit boolean")
        # The one-round voting setup changes ConfigParam 11 and so the Genesis.
        network.config.enable_config_voting = config_voting
        network.config.genesis_time = profile["genesis_time"]
        network.config.genesis_wallet_seed = hashlib.sha256(
            profile["genesis_wallet_seed_label"].encode()
        ).digest()
        network.config.bootstrap_validator_set_valid_for = profile[
            "bootstrap_validator_set_valid_for"
        ]
        for key, value in genesis_economics(profile).items():
            if not hasattr(network.config, key):
                raise RuntimeError(f"Unknown Genesis economics option: {key}")
            setattr(network.config, key, value)
        for consensus in [network.config.mc_consensus, network.config.shard_consensus]:
            for key, value in profile["consensus"].items():
                if not hasattr(consensus, key):
                    raise RuntimeError(f"Unknown frozen consensus option: {key}")
                setattr(consensus, key, value)
        dht = network.create_dht_node()
        members = []
        for i in range(member_count):
            transport = Key(
                SigningKey(
                    hashlib.sha256(f"n6-validator-transport-{i}".encode()).digest()
                )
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
        import tostester.zerostate as genesis_module

        original = None
        if "validator_weights" in profile:
            original = install_matrix_weights(genesis_module, members, expected_weights)
        try:
            generated = network._get_or_generate_zerostate().masterchain
        finally:
            if original is not None:
                genesis_module.run_fift = original
        zero = {
            "workchain": -1,
            "shard": str(-(1 << 63)),
            "seqno": 0,
            "root_hash": base64.b64encode(generated.root_hash).decode(),
            "file_hash": base64.b64encode(generated.file_hash).decode(),
        }
        zero["@type"] = "tosNode.blockIdExt"
        shard_genesis = network.zerostate.shardchain
        shard_zero = {
            "workchain": 0,
            "shard": str(-(1 << 63)),
            "seqno": 0,
            "root_hash": base64.b64encode(shard_genesis.root_hash).decode(),
            "file_hash": base64.b64encode(shard_genesis.file_hash).decode(),
        }
        shard_zero["@type"] = "tosNode.blockIdExt"
        write(
            root / "genesis.json",
            {
                "zerostate": zero,
                "workchain_zerostate": shard_zero,
                "profile_sha256": digest(args.genesis_profile),
                "body_sha256": digest(generated.file),
            },
        )
        if profile["expected_zerostate"] is not None and identity(zero) != identity(
            profile["expected_zerostate"]
        ):
            raise RuntimeError(
                "Generated Genesis differs from the frozen full identity"
            )
        if profile.get("expected_workchain_zerostate") is not None and identity(
            shard_zero
        ) != identity(profile["expected_workchain_zerostate"]):
            raise RuntimeError(
                "Generated workchain Genesis differs from the frozen full identity"
            )
        write(
            root / "frozen-profile.json",
            {
                **profile,
                "expected_zerostate": zero,
                "expected_workchain_zerostate": shard_zero,
            },
        )
        if args.prepare_genesis_only:
            return {
                "status": "genesis_prepared_only",
                "zerostate": zero,
                "active_validators_started": False,
            }
        await dht.run(StartOptions(threads=1, verbosity=3))
        for i, node in enumerate(members[: args.cpp_count]):
            address = f"127.0.0.1:{reserve_port(socket.SOCK_STREAM, tcp_used)}"
            node_args = ["--json-rpc-address", address, *state_ttl_args(args)]
            if suites is not None:
                # The isolated rehearsal starts at the frozen v17 zerostate.
                node_args.append("--skip-key-sync")
            options = StartOptions(threads=2, verbosity=args.cpp_verbosity, args=node_args)
            await node.run(options)
            cpp_options.append(options)
            cpp_nodes.append(node)
            endpoint_names.append(f"cpp-{i}")
            endpoints.append("http://" + address + "/jsonRPC")
            lite_configs.append(node.liteserver_config)
        ext_full_node = None
        if getattr(args, "ext_sizes", None) is not None:
            # A native full node outside every validator set: the external
            # messages it relays reach the validators only by broadcast.
            ext_full_node = network.create_full_node()
            ext_full_node.announce_to(dht)
            address = f"127.0.0.1:{reserve_port(socket.SOCK_STREAM, tcp_used)}"
            await ext_full_node.run(
                StartOptions(
                    threads=2,
                    verbosity=args.cpp_verbosity,
                    args=["--json-rpc-address", address, *state_ttl_args(args)],
                )
            )
            ext_full_node.ext_endpoint = "http://" + address + "/jsonRPC"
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
        if identity(
            json.loads(global_config.read_text())["validator"]["zero_state"]
        ) != identity(zero):
            raise RuntimeError(
                "Generated C++ global configuration differs from the frozen Genesis"
            )
        expected_creators = {
            base64.b64encode(
                hashlib.sha256(f"n6-validator-id-{i}".encode()).digest()
            ).decode(): ("cpp" if i < args.cpp_count else "rust", i)
            for i in range(member_count)
        }
        workload = workload_task = None
        follower = None
        try:
            for i in range(args.cpp_count, member_count):
                directory = root / f"rust-{i}"
                address, _prepared = await prepare_rust(
                    args, directory, i, network, global_config, tcp_used, udp_used
                )
                process, start_ticks = await launch_rust(
                    args,
                    directory,
                    i,
                    extra_env=adversary_environment(args, root, i),
                )
                rust_nodes.append(
                    {
                        "index": i,
                        "directory": directory,
                        "process": process,
                        "start_ticks": start_ticks,
                    }
                )
                endpoint_names.append(f"rust-{i}")
                endpoints.append("http://" + address + "/jsonRPC")
                if args.verify_workchain or args.verify_certificates:
                    client = json.loads(
                        (directory / "lite_client_config.json").read_text()
                    )
                    lite_configs.append(
                        tos_api.Liteclient_config_global(
                            liteservers=[
                                tos_api.Liteserver_desc(
                                    id=tos_api.Pub_ed25519(
                                        key=base64.b64decode(
                                            client["server_key"]["pub_key"]
                                        )
                                    ),
                                    ip=2130706433,
                                    port=int(
                                        client["server_address"].rsplit(":", 1)[1]
                                    ),
                                )
                            ],
                            validator=network.zerostate.as_validator_config(),
                        )
                    )
                write(
                    root / "processes.json",
                    {
                        "cpp": {node.name: node.process_id for node in cpp_nodes},
                        "rust": {
                            str(node["index"]): {
                                "pid": node["process"].pid,
                                "start_ticks": node["start_ticks"],
                            }
                            for node in rust_nodes
                        },
                    },
                )
            write(root / "rpc-endpoints.json", dict(zip(endpoint_names, endpoints)))
            if observer_plan is not None or getattr(args, "ext_sizes", None) is not None:
                follower = await start_plumtree_follower(
                    args, root, network, global_config, tcp_used, udp_used
                )
            if rust_nodes:
                first_prepared = json.loads(
                    (rust_nodes[0]["directory"] / "validator-prepared.json").read_text()
                )
            else:
                # This offline decoder validates the frozen committee; no Rust
                # validator process or network participant starts in this mode.
                _, first_prepared = await prepare_rust(
                    args,
                    root / "committee-probe",
                    0,
                    network,
                    global_config,
                    tcp_used,
                    udp_used,
                )
            write(
                root / "processes.json",
                {
                    "cpp": {node.name: node.process_id for node in cpp_nodes},
                    "rust": {
                        str(node["index"]): {
                            "pid": node["process"].pid,
                            "start_ticks": node["start_ticks"],
                        }
                        for node in rust_nodes
                    },
                },
            )
            comparison_index = (
                args.cpp_count if 0 < args.cpp_count < member_count else 1
            )
            body_index = args.cpp_count if rust_nodes else 0
            master = next(
                s
                for s in first_prepared["sessions"]
                if s["masterchain"] and s["catchain_seqno"] == 0
            )
            weights = {m["validator_id"]: m["weight"] for m in master["committee"]}
            if len(weights) != member_count or set(weights) != {
                base64.b64decode(c).hex() for c in expected_creators
            }:
                raise RuntimeError(
                    "Authenticated committee differs from the declared reserved identities"
                )
            desired_weights = {
                hashlib.sha256(f"n6-validator-id-{i}".encode()).hexdigest(): w
                for i, w in expected_weights.items()
            }
            if weights != desired_weights:
                raise RuntimeError(
                    "Prepared committee differs from the frozen member weights"
                )
            total = sum(weights.values())
            cpp_weight = sum(
                weights[hashlib.sha256(f"n6-validator-id-{i}".encode()).hexdigest()]
                for i in range(args.cpp_count)
            )
            write(
                root / "quorum.json",
                {
                    "total_weight": total,
                    "quorum_weight": quorum_threshold(total),
                    "cpp_weight": cpp_weight,
                    "rust_weight": total - cpp_weight,
                    "cpp_alone_can_finalize": cpp_weight >= quorum_threshold(total),
                },
            )
            observations = [{} for _ in endpoints]
            checked_keys, creators = set(), {}
            workchain_keys, workchain_creators = set(), {}
            workchain_checks = []
            observer_receipts = {}
            rotation_receipts = None
            workchain_history_cache = {}
            masterchain_history_cache = {}
            historical_masterchain_checks = set()
            deadline = time.monotonic() + args.timeout
            if getattr(args, "deploy_workchain_account", False) or getattr(
                args, "deploy_roundtrip", False
            ):
                if getattr(args, "deploy_roundtrip", False):
                    from roundtrip_fixture import RoundtripDeployment

                    workload_type = RoundtripDeployment
                else:
                    from workchain_deployment_fixture import WorkchainDeployment

                    workload_type = WorkchainDeployment
                workload = workload_type(
                    args,
                    root,
                    network,
                    cpp_nodes[0],
                    lite_configs,
                    endpoint_names,
                    rust_nodes,
                )
                workload_task = asyncio.create_task(workload.deploy(deadline))
            while time.monotonic() < deadline:
                if workload_task is not None and workload_task.done():
                    workload_task.result()
                if workload is not None:
                    await workload.poll(deadline)
                for node in rust_nodes:
                    if node["process"].returncode is not None:
                        raise RuntimeError(
                            f"Rust {node['index']} exited {node['process'].returncode}"
                        )
                replies = await asyncio.gather(
                    *(
                        asyncio.to_thread(rpc, url, "getMasterchainInfo")
                        for url in endpoints
                    ),
                    return_exceptions=True,
                )
                for n, reply in enumerate(replies):
                    if isinstance(reply, BaseException):
                        continue
                    if identity(reply["init"]) != identity(zero):
                        raise RuntimeError(
                            f"RPC network identity mismatch: {endpoint_names[n]}"
                        )
                    observations[n][identity(reply["last"])] = reply
                    if len(observations[n]) > 512:
                        del observations[n][next(iter(observations[n]))]
                common = set.intersection(*(set(items) for items in observations))
                common = sorted(
                    (
                        key
                        for key in common
                        if key[2] >= args.min_height and key not in checked_keys
                    ),
                    key=lambda key: key[2],
                    reverse=True,
                )
                write(
                    root / "status.json",
                    {
                        "status": "waiting_for_all_creators",
                        "heights": {
                            name: (
                                reply["last"]["seqno"]
                                if not isinstance(reply, BaseException)
                                else None
                            )
                            for name, reply in zip(endpoint_names, replies)
                        },
                        "creators": list(creators),
                        "workchain_creators": list(workchain_creators),
                        "common_checkpoints": len(common),
                    },
                )
                for key in common:
                    infos = [items[key] for items in observations]
                    if any(
                        info["state_root_hash"] != infos[0]["state_root_hash"]
                        for info in infos
                    ):
                        raise RuntimeError(f"Applied state roots differ at MC{key[2]}")
                    directory = root / "checks" / str(key[2])
                    directory.mkdir(parents=True)
                    if rust_nodes:
                        block = await asyncio.to_thread(
                            rpc,
                            endpoints[body_index],
                            "getBlock",
                            {
                                k: infos[0]["last"][k]
                                for k in [
                                    "workchain",
                                    "shard",
                                    "seqno",
                                    "root_hash",
                                    "file_hash",
                                ]
                            },
                        )
                    else:
                        block = await cpp_block(
                            snapshot, cpp_nodes[0], infos[0]["last"], directory
                        )
                    sample = {
                        "zerostate": zero,
                        "reference": infos[0],
                        "references": dict(zip(endpoint_names, infos)),
                        "comparison": infos[comparison_index],
                        "comparison_endpoint": endpoint_names[comparison_index],
                        "block": block,
                        "body_transport": "native_rust_rpc"
                        if rust_nodes
                        else "native_cpp_liteserver",
                    }
                    if member_count != 4:
                        sample["fixture_validator_count"] = member_count
                    if args.verify_certificates:
                        sample["masterchain_state"] = await native_state(
                            snapshot,
                            lite_configs[0],
                            endpoint_names[0],
                            infos[0]["last"],
                            directory / "mc-state",
                        )
                        sample["governing_zerostate_boc"] = base64.b64encode(
                            generated.file.read_bytes()
                        ).decode()
                        if rust_nodes:
                            certs = await asyncio.gather(
                                *(
                                    asyncio.to_thread(
                                        rpc,
                                        url,
                                        "getMasterchainBlockSignatures",
                                        {"seqno": key[2]},
                                    )
                                    for url in endpoints[args.cpp_count :]
                                )
                            )
                            sample["certificates"] = [
                                {"kind": "rpc", "name": name, "value": cert}
                                for name, cert in zip(
                                    endpoint_names[args.cpp_count :], certs
                                )
                            ]
                        else:
                            sample["certificates"] = [
                                await cpp_certificate(
                                    snapshot,
                                    cpp_nodes[0],
                                    zero,
                                    infos[0]["last"],
                                    directory,
                                )
                            ]
                    write(directory / "sample.json", sample)
                    await child_checked(
                        [
                            args.block_checker,
                            directory / "sample.json",
                            directory / "checked.json",
                        ],
                        directory / "checker.log",
                    )
                    checked = json.loads((directory / "checked.json").read_text())
                    if args.verify_certificates:
                        check_committee_weights(
                            checked,
                            expected_weights,
                            lambda i: base64.b64encode(
                                hashlib.sha256(f"n6-validator-id-{i}".encode()).digest()
                            ).decode(),
                        )
                    if workload is not None and getattr(
                        args, "deploy_roundtrip", False
                    ):
                        await workload.observe(sample, checked, directory, deadline)
                    if args.verify_workchain:
                        tops = [
                            top
                            for top in checked["shard_tops"]
                            if int(top["workchain"]) == 0
                            and int(top["shard"]) == -(1 << 63)
                            and int(top["seqno"]) > 0
                            and identity(top) not in workchain_keys
                        ]
                        if len(tops) > 1:
                            raise RuntimeError(
                                "Multiple full workchain-0 anchors in one masterchain block"
                            )
                        if tops:
                            top = tops[0]
                            wc_dir = directory / "workchain"
                            wc_dir.mkdir()
                            if rust_nodes:
                                wc_block = await asyncio.to_thread(
                                    rpc,
                                    endpoints[body_index],
                                    "getBlock",
                                    {
                                        k: top[k]
                                        for k in [
                                            "workchain",
                                            "shard",
                                            "seqno",
                                            "root_hash",
                                            "file_hash",
                                        ]
                                    },
                                )
                            else:
                                wc_block = await cpp_block(
                                    snapshot, cpp_nodes[0], top, wc_dir
                                )
                            states = await asyncio.gather(
                                *(
                                    native_state(
                                        snapshot, config, name, top, wc_dir / name
                                    )
                                    for name, config in zip(
                                        endpoint_names, lite_configs
                                    )
                                )
                            )
                            sample["workchain"] = {"block": wc_block, "states": states}
                            write(directory / "sample.json", sample)
                            await child_checked(
                                [
                                    args.block_checker,
                                    directory / "sample.json",
                                    directory / "workchain-checked.json",
                                ],
                                directory / "workchain-checker.log",
                            )
                            checked = json.loads(
                                (directory / "workchain-checked.json").read_text()
                            )
                            workchain_checks.append(checked["workchain_check"])
                            record_workchain_creator(
                                checked["workchain_check"],
                                directory,
                                infos[0]["last"],
                                expected_creators,
                                rust_nodes,
                                workchain_keys,
                                workchain_creators,
                                root,
                            )
                            if workload is not None:
                                await workload.observe(
                                    sample, checked, directory, deadline
                                )
                            if args.workchain_creator_history:
                                from workchain_history_fixture import (
                                    collect_workchain_history,
                                )

                                historical = await collect_workchain_history(
                                    args,
                                    cpp_nodes,
                                    lite_configs,
                                    endpoint_names,
                                    range(member_count),
                                    sample,
                                    checked,
                                    directory,
                                    deadline,
                                    set(expected_creators) - set(workchain_creators),
                                    "before",
                                    0,
                                    0,
                                    workchain_history_cache,
                                )
                                for wc_check, historical_directory in historical:
                                    historical_sample = json.loads(
                                        (
                                            historical_directory / "sample.json"
                                        ).read_text()
                                    )
                                    record_workchain_creator(
                                        wc_check,
                                        historical_directory,
                                        historical_sample["reference"]["last"],
                                        expected_creators,
                                        rust_nodes,
                                        workchain_keys,
                                        workchain_creators,
                                        root,
                                    )
                    checked_keys.add(key)
                    creator = checked["created_by"]
                    if creator not in expected_creators:
                        raise RuntimeError("Accepted block has an unexpected creator")
                    language, member = expected_creators[creator]
                    evidence = {
                        "member": member,
                        "language": language,
                        "block_check": checked,
                        "sample_directory": str(directory),
                    }
                    if language == "rust":
                        node = next(
                            node for node in rust_nodes if node["index"] == member
                        )
                        text = (node["directory"] / "node.log").read_text(
                            errors="replace"
                        )
                        pattern = (
                            r"^\(-1:8000000000000000, "
                            + str(key[2])
                            + r"\): ValidatorGroup::on_generate_slot: .*Collation successful$"
                        )
                        match = re.search(pattern, text, re.MULTILINE)
                        if not match:
                            continue
                        evidence["local_collation"] = match.group(0)
                    creators.setdefault(creator, evidence)
                    write(root / "creators.json", creators)
                    if getattr(args, "masterchain_creator_history", False):
                        from masterchain_history import (
                            collect_masterchain_history,
                            record_masterchain_history,
                        )

                        historical_mc = await collect_masterchain_history(
                            args,
                            cpp_nodes,
                            lite_configs,
                            endpoint_names,
                            sample,
                            checked,
                            directory,
                            deadline,
                            set(expected_creators) - set(creators),
                            expected_weights,
                            masterchain_history_cache,
                        )
                        for item in historical_mc:
                            record_masterchain_history(
                                item,
                                infos[0]["last"],
                                expected_creators,
                                rust_nodes,
                                creators,
                                root,
                            )
                            historical_masterchain_checks.add(
                                identity(item[0]["block"])
                            )
                    if observer_plan is not None and set(creators) == set(
                        expected_creators
                    ):
                        observer_receipts = private_observer_receipts(
                            rust_nodes, workchain_checks, root, cpp_nodes
                        )
                        observer_receipts["follower"] = follower_receipt(
                            follower, observations, rust_nodes, args.cpp_count
                        )
                        write(root / "private-observer.json", observer_receipts)
                        if observer_plan.get("min_observer_sessions") is not None:
                            rotation_receipts = await observer_rotation(
                                args, rust_nodes, observer_receipts, workchain_checks,
                                observer_plan, root,
                            )
                    entry_plan = getattr(args, "protocol_entry", None)
                    entry_missing = []
                    if entry_plan is not None and set(creators) == set(
                        expected_creators
                    ):
                        entry_receipts = protocol_entry_receipts(
                            rust_nodes, workchain_checks, cpp_nodes, args.cpp_count
                        )
                        entry_missing = protocol_entry_missing(
                            entry_receipts, entry_plan, args.cpp_count
                        )
                        write(
                            root / "protocol-entry.json",
                            {
                                "plan": entry_plan,
                                "missing": entry_missing,
                                "members": entry_receipts,
                            },
                        )
                    if (
                        set(creators) == set(expected_creators)
                        and (entry_plan is None or not entry_missing)
                        and (
                            not args.verify_workchain
                            or (
                                any(
                                    complete_observer(receipt, observer_plan)
                                    for member, receipt in observer_receipts.items()
                                    if member != "follower"
                                )
                                and observer_receipts["follower"]["plumtree_deliveries"] > 0
                                and attributed_follower(
                                    observer_receipts["follower"], args.cpp_count
                                )
                                and observer_receipts["follower"]["common_masterchain_block"]
                                and (
                                    observer_plan.get("min_observer_sessions") is None
                                    or rotation_receipts["complete"]
                                )
                                if observer_plan is not None
                                else set(workchain_creators) == set(expected_creators)
                            )
                        )
                        and (workload is None or workload.verified is not None)
                    ):
                        for path, expected in artifacts.items():
                            if digest(Path(path)) != expected:
                                raise RuntimeError(
                                    "An executable changed during matrix validation"
                                )
                        threshold_fault = None
                        if matrix_threshold_plan(profile, args.cpp_count) is not None:
                            from threshold_fault_fixture import exercise_threshold_fault

                            threshold_fault = await exercise_threshold_fault(
                                args,
                                root,
                                members,
                                endpoints,
                                lite_configs,
                                rust_nodes,
                                zero,
                                base64.b64encode(generated.file.read_bytes()).decode(),
                                checked,
                                artifacts,
                                profile,
                                deadline,
                            )
                        adversary_matrix = None
                        if getattr(args, "adversary_matrix", None) is not None:
                            from adversary_fixture import exercise_adversary_matrix

                            adversary_matrix = await exercise_adversary_matrix(
                                args,
                                root,
                                members,
                                cpp_nodes,
                                endpoints,
                                lite_configs,
                                rust_nodes,
                                zero,
                                base64.b64encode(generated.file.read_bytes()).decode(),
                                artifacts,
                                profile,
                            )
                        role_matrix = None
                        if getattr(args, "role_matrix", None) is not None:
                            from role_matrix_fixture import exercise_role_matrix

                            role_matrix = await exercise_role_matrix(
                                args,
                                root,
                                members,
                                cpp_nodes,
                                endpoints,
                                lite_configs,
                                rust_nodes,
                                zero,
                                base64.b64encode(generated.file.read_bytes()).decode(),
                                artifacts,
                                profile,
                            )
                        performance = None
                        if getattr(args, "performance_window", None) is not None:
                            from leader_window_perf import exercise_performance_window

                            performance = await exercise_performance_window(
                                args, root, cpp_nodes, cpp_options, rust_nodes, profile
                            )
                        config_change = None
                        if getattr(args, "config_change", False):
                            # After every creator and the roundtrip are
                            # proven: the change makes a key block, and the
                            # later traffic gives candidates under the new
                            # value. The offline two-way matrix validates them.
                            from governance_fixture import exercise_config_change

                            config_change = await exercise_config_change(
                                root,
                                workload,
                                cpp_nodes,
                                time.monotonic() + 300,
                                args.config_change,
                            )
                        isolated_admission = None
                        if getattr(args, "isolated_admission", None) is not None:
                            from isolated_admission_fixture import (
                                exercise_isolated_admission,
                            )

                            isolated_admission = await exercise_isolated_admission(
                                args,
                                root,
                                cpp_nodes,
                                endpoints,
                                lite_configs,
                                rust_nodes,
                                zero,
                                base64.b64encode(generated.file.read_bytes()).decode(),
                                artifacts,
                                profile,
                            )
                        contract_corpus = None
                        if getattr(args, "contract_corpus", False):
                            # After the roundtrip (and any configuration
                            # change): deploy and drive the target contracts,
                            # then capture the masterchain window that carries
                            # them while the native liteserver still serves it.
                            from contract_corpus_fixture import exercise_contract_corpus

                            contract_corpus = await exercise_contract_corpus(
                                args, root, workload, cpp_nodes, time.monotonic() + 900
                            )
                        ext_sizes = None
                        if getattr(args, "ext_sizes", None) is not None:
                            from ext_size_fixture import exercise_ext_sizes

                            submitters = {"cpp-full-node": ext_full_node.ext_endpoint}
                            submitters["rust-full-node"] = follower["endpoint"]
                            submitters["cpp-0"] = endpoints[0]
                            submitters[f"rust-{args.cpp_count}"] = endpoints[
                                endpoint_names.index(f"rust-{args.cpp_count}")
                            ]
                            ext_sizes = await exercise_ext_sizes(
                                args,
                                root,
                                workload,
                                submitters,
                                {node.name: node.log_path for node in cpp_nodes},
                                {
                                    f"rust-{node['index']}": node["directory"] / "node.log"
                                    for node in rust_nodes
                                },
                                time.monotonic() + 1800,
                            )
                        weighted_group = None
                        if getattr(args, "weighted_group", None) is not None:
                            from weighted_group_fixture import exercise_weighted_group

                            weighted_group = await exercise_weighted_group(
                                args,
                                root,
                                members,
                                cpp_nodes,
                                endpoints,
                                lite_configs,
                                rust_nodes,
                                zero,
                                base64.b64encode(generated.file.read_bytes()).decode(),
                                artifacts,
                                profile,
                            )
                        return {
                            **(
                                {"config_change": config_change}
                                if config_change is not None
                                else {}
                            ),
                            **(
                                {"contract_corpus": contract_corpus}
                                if contract_corpus is not None
                                else {}
                            ),
                            **(
                                {"ext_sizes": ext_sizes}
                                if ext_sizes is not None
                                else {}
                            ),
                            **(
                                {"weighted_group": weighted_group}
                                if weighted_group is not None
                                else {}
                            ),
                            **(
                                {"isolated_admission": isolated_admission}
                                if isolated_admission is not None
                                else {}
                            ),
                            **(
                                {"role_matrix": role_matrix}
                                if role_matrix is not None
                                else {}
                            ),
                            **(
                                {"performance_restart_recovery": performance}
                                if performance is not None
                                else {}
                            ),
                            **(
                                {"adversary_matrix": adversary_matrix}
                                if adversary_matrix is not None
                                else {}
                            ),
                            **(
                                {workload.result_key: workload.verified}
                                if workload is not None
                                else {}
                            ),
                            "threshold_fault": threshold_fault,
                            "status": (
                                "all_four_creators_accepted_with_matching_states"
                                if member_count == 4
                                else "all_declared_creators_accepted_with_matching_states"
                            ),
                            "validator_count": member_count,
                            "cpp_count": args.cpp_count,
                            "rust_count": member_count - args.cpp_count,
                            "control_kind": (
                                "all_cpp"
                                if args.cpp_count == member_count
                                else "all_rust"
                                if args.cpp_count == 0
                                else "mixed"
                            ),
                            "creators": creators,
                            "common_state_checkpoints": len(checked_keys),
                            "final_certificates_required": args.verify_certificates,
                            "workchain_states_required": args.verify_workchain,
                            "workchain_creator_history": args.workchain_creator_history,
                            "masterchain_creator_history": getattr(
                                args, "masterchain_creator_history", False
                            ),
                            "historical_masterchain_checkpoints": len(
                                historical_masterchain_checks
                            ),
                            "workchain_creators": workchain_creators,
                            "workchain_state_checkpoints": len(workchain_keys),
                            **(
                                {"private_observer": observer_receipts}
                                if observer_plan is not None
                                else {}
                            ),
                            **(
                                {"observer_rotation": rotation_receipts}
                                if rotation_receipts is not None
                                else {}
                            ),
                            **(
                                {
                                    "protocol_entry": json.loads(
                                        (root / "protocol-entry.json").read_text()
                                    )
                                }
                                if entry_plan is not None
                                else {}
                            ),
                            "mixed_validator_qualified": False,
                        }
                await asyncio.sleep(0.1)
            raise TimeoutError(
                f"Not all {member_count} declared creators were accepted within {args.timeout} seconds"
            )
        finally:
            if workload_task is not None:
                workload_task.cancel()
                await asyncio.gather(workload_task, return_exceptions=True)
            if follower is not None:
                follower_code = await stop_rust(follower)
                write(root / "follower-shutdown.json", {"code": follower_code})
            codes = await asyncio.gather(
                *(stop_rust(node) for node in rust_nodes), return_exceptions=True
            )
            write(
                root / "rust-shutdown.json",
                {
                    str(node["index"]): (
                        str(code) if isinstance(code, BaseException) else code
                    )
                    for node, code in zip(rust_nodes, codes)
                },
            )
            if any(code != 0 for code in codes) and sys.exception() is None:
                raise RuntimeError(
                    "At least one owned Rust process did not shut down normally"
                )


async def start_plumtree_follower(args, root, network, global_config, tcp_used, udp_used):
    """Start one Rust full node outside every validator set. Validators
    publish Plumtree broadcasts only to members that receive them, so this
    node is the receiver that closes the public/fast-sync Plumtree loop."""
    directory = root / "rust-follower"
    directory.mkdir()
    (directory / "zero").mkdir()
    for state in [network.zerostate.masterchain, network.zerostate.shardchain]:
        shutil.copyfile(
            state.file, directory / "zero" / (state.file_hash.hex() + ".boc")
        )
    shutil.copyfile(global_config, directory / "global.json")
    address = f"127.0.0.1:{reserve_port(socket.SOCK_STREAM, tcp_used)}"
    write(
        directory / "default_config.json",
        {
            "log_config_name": "node-log.yml",
            "ton_global_config_name": "global.json",
            "internal_db_path": str(directory / "node_db"),
            "ip_address": f"127.0.0.1:{reserve_port(socket.SOCK_DGRAM, udp_used)}",
            "ip_address_quic": f"127.0.0.1:{reserve_port(socket.SOCK_DGRAM, udp_used)}",
            "boot_from_zerostate": True,
            "restore_db": True,
            "archival_mode": None,
            "json_rpc_server": {"address": address},
        },
    )
    (directory / "node-log.yml").write_text(
        "appenders:\n  console:\n    kind: console\n    encoder:\n      pattern: '{m}{n}'\n"
        "root:\n  level: info\n  appenders: [console]\n"
        "loggers:\n  plumtree:\n    level: debug\n"
        + (
            "  ext_messages:\n    level: debug\n"
            if getattr(args, "ext_sizes", None) is not None
            else ""
        )
    )
    command = [
        str(args.rust_node),
        "--configs",
        str(directory),
        "--zerostate",
        str(directory / "zero"),
        "--initial-sync-disabled",
    ]
    # The first start only generates the node's own configuration and keys.
    await child_checked(command, directory / "generate-config.log", cwd=directory)
    if not (directory / "config.json").is_file():
        raise RuntimeError("Rust follower did not generate its configuration")
    log = (directory / "node.log").open("w")
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            cwd=directory,
            stdout=log,
            stderr=log,
            env={**os.environ, "TOKIO_WORKER_THREADS": "2"},
            start_new_session=True,
        )
    finally:
        log.close()
    return {
        "index": "follower",
        "directory": directory,
        "process": process,
        "endpoint": "http://" + address + "/jsonRPC",
    }


def follower_receipt(follower, observations, rust_nodes, cpp_count):
    """The follower received Plumtree broadcasts, each attributed to the
    native or Rust node that signed it, and reached a masterchain block that
    every validator endpoint also reported."""
    from private_observer import PLUMTREE_DELIVERED, attribute_deliveries

    text = (follower["directory"] / "node.log").read_text(errors="replace")
    attribution = attribute_deliveries(
        text,
        [
            (node["directory"] / "node.log").read_text(errors="replace")
            for node in rust_nodes
        ],
        cpp_count,
    )
    try:
        reply = rpc(follower["endpoint"], "getMasterchainInfo")
    except Exception as error:  # an unavailable endpoint keeps the loop open
        return {"plumtree_deliveries": len(PLUMTREE_DELIVERED.findall(text)),
                "attribution": attribution,
                "rpc_error": str(error), "common_masterchain_block": None}
    last = identity(reply["last"])
    # Each endpoint is sampled at its own moment, so the follower's current
    # head is rarely one every validator endpoint was sampled at. Any head
    # the follower reported counts once every validator endpoint reported
    # the same block with the same state root.
    seen = follower.setdefault("seen", {})
    seen[last] = reply["state_root_hash"]
    if len(seen) > 512:
        del seen[next(iter(seen))]
    common = [
        key
        for key, state in seen.items()
        if all(
            key in items and items[key]["state_root_hash"] == state
            for items in observations
        )
    ]
    return {
        "plumtree_deliveries": len(PLUMTREE_DELIVERED.findall(text)),
        "attribution": attribution,
        "masterchain_seqno": last[2],
        "common_masterchain_block": bool(common),
        "common_masterchain_seqno": max((key[2] for key in common), default=None),
    }


def attributed_follower(receipt, cpp_count):
    """Every follower delivery has a known signer, Rust-signed carriers
    reached the follower and, with native validators, so did native-signed
    ones."""
    attribution = receipt["attribution"]
    return (
        attribution["unattributed"] == 0
        and attribution["rust"] > 0
        and (cpp_count == 0 or attribution["native"] > 0)
    )


def private_observer_receipts(rust_nodes, workchain_checks, root, cpp_nodes=()):
    from private_observer import member_receipt, native_member_receipt

    receipts = {}
    rust_logs = {
        node["index"]: (node["directory"] / "node.log").read_text(errors="replace")
        for node in rust_nodes
    }
    # Native member i is the i-th started native node.
    for member, node in enumerate(cpp_nodes):
        directory = Path(node._directory)
        consensus = directory / "consensus"
        session_logs = directory / "session-logs"
        receipt = native_member_receipt(
            member,
            sorted(p.name for p in consensus.iterdir()) if consensus.is_dir() else [],
            session_logs.read_text(errors="replace") if session_logs.is_file() else "",
            rust_logs,
        )
        if receipt is not None:
            receipts[str(member)] = receipt
    for node in rust_nodes:
        member = node["index"]
        prepared = json.loads(
            (node["directory"] / "validator-prepared.json").read_text()
        )
        receipt = member_receipt(
            member,
            (node["directory"] / "node.log").read_text(errors="replace"),
            prepared,
            workchain_checks,
            base64.b64encode(
                hashlib.sha256(f"n6-validator-id-{member}".encode()).digest()
            ).decode(),
        )
        if receipt is not None:
            receipts[str(member)] = receipt
    write(root / "private-observer.json", receipts)
    return receipts


async def observer_rotation(args, rust_nodes, receipts, workchain_checks, plan, root):
    """Restart the first Rust member that closed an observer loop, once, and
    collect each Rust member's sessions in order and its loop after the
    restart."""
    from private_observer import (
        restart_candidate,
        restart_receipt,
        rotation_complete,
        rotation_receipt,
    )

    if plan.get("restart_observer") and not any("restarted" in n for n in rust_nodes):
        for node in rust_nodes:
            if restart_candidate(receipts.get(str(node["index"])), plan) is not None:
                await restart_observer(args, node)
                break
    rotations, restarts = {}, {}
    for node in rust_nodes:
        member = str(node["index"])
        log = (node["directory"] / "node.log").read_text(errors="replace")
        rotations[member] = rotation_receipt(member, log, workchain_checks)
        restart = restart_receipt(
            node["index"], log, workchain_checks,
            base64.b64encode(
                hashlib.sha256(f"n6-validator-id-{node['index']}".encode()).digest()
            ).decode(),
        )
        if restart is not None:
            restarts[member] = restart
    result = {
        "rotations": rotations,
        "restarts": restarts,
        "complete": rotation_complete(receipts, rotations, restarts, plan),
    }
    write(root / "observer-rotation.json", result)
    return result


def protocol_entry_receipts(rust_nodes, workchain_checks, cpp_nodes, cpp_count):
    """Each member's Simplex protocol entries: Rust members from their logs,
    native members from their logs, consensus directories and session-logs.
    Native member i is the i-th started native node."""
    from private_observer import native_member_receipt as native_observer_receipt
    from protocol_entry import native_member_receipt, rust_member_receipt

    def creator(i):
        return base64.b64encode(
            hashlib.sha256(f"n6-validator-id-{i}".encode()).digest()
        ).decode()

    native_ids = {creator(i) for i in range(cpp_count)}
    rust_logs = {
        node["index"]: (node["directory"] / "node.log").read_text(errors="replace")
        for node in rust_nodes
    }
    receipts = {}
    for member, node in enumerate(cpp_nodes):
        directory = Path(node._directory)
        consensus = directory / "consensus"
        dirs = sorted(p.name for p in consensus.iterdir()) if consensus.is_dir() else []
        log = directory / "log"
        receipt = native_member_receipt(
            member, log.read_text(errors="replace") if log.is_file() else "", dirs
        )
        session_logs = directory / "session-logs"
        observed = native_observer_receipt(
            member,
            dirs,
            session_logs.read_text(errors="replace") if session_logs.is_file() else "",
            rust_logs,
        )
        receipt["observer_sessions"] = (
            observed["observer_sessions"] if observed is not None else {}
        )
        receipts[str(member)] = receipt
    for node in rust_nodes:
        member = node["index"]
        receipts[str(member)] = rust_member_receipt(
            member, rust_logs[member], workchain_checks, creator(member), native_ids
        )
    return receipts


def protocol_entry_missing(receipts, plan, cpp_count):
    from protocol_entry import missing

    return missing(receipts, plan, cpp_count)


def complete_observer(receipt, plan):
    from private_observer import complete, native_complete

    if receipt is not None and receipt.get("language") == "cpp":
        return native_complete(receipt, plan)
    return complete(receipt, plan)


def require_history_scope(args, member_count):
    if (
        args.workchain_creator_history
        or getattr(args, "masterchain_creator_history", False)
    ) and (
        member_count not in (3, 4, 6)
        or args.cpp_count < 1
        or not args.verify_certificates
        or not args.verify_workchain
    ):
        raise ValueError(
            "Historical creator checks require three, four or six members, a C++ body source, certificates and full states"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--rust-node", type=Path)
    parser.add_argument(
        "--production-rust-node",
        type=Path,
        help="default production build of the node, for the isolated admission case",
    )
    parser.add_argument("--validator-preparer", type=Path)
    parser.add_argument("--block-checker", type=Path)
    parser.add_argument("--rust-revision")
    parser.add_argument("--cpp-count", type=int, choices=range(7), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--base-port", type=int, default=55700)
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--min-height", type=int, default=1)
    parser.add_argument(
        "--state-ttl",
        type=int,
        help="Pass this state TTL in seconds to every node, so state GC deletes within a run",
    )
    parser.add_argument(
        "--genesis-profile",
        type=Path,
        default=Path(__file__).with_name("testnet-v16.json"),
    )
    parser.add_argument("--prepare-genesis-only", action="store_true")
    parser.add_argument("--verify-certificates", action="store_true")
    parser.add_argument("--verify-workchain", action="store_true")
    workloads = parser.add_mutually_exclusive_group()
    workloads.add_argument(
        "--deploy-workchain-account",
        action="store_true",
        help="Require one funded local WC deployment with exact transaction and all endpoint states",
    )
    workloads.add_argument(
        "--deploy-roundtrip",
        action="store_true",
        help="Require a funded MC-WC-MC roundtrip with joint transaction and state proof",
    )
    parser.add_argument(
        "--roundtrip-traffic",
        type=int,
        default=0,
        help="After the roundtrip, repeat both cross-workchain transfers this many times",
    )
    parser.add_argument(
        "--config-change",
        nargs="?",
        const="forward-prices",
        choices=["forward-prices", "capabilities"],
        help=(
            "After the roundtrip traffic, change a parameter by native validator votes: "
            "ConfigParam 25 prices (forward-prices, the default) or the ConfigParam 8 "
            "capabilities (capabilities)"
        ),
    )
    parser.add_argument(
        "--contract-corpus",
        action="store_true",
        help="After the roundtrip traffic, deploy and drive the target contracts and capture their blocks",
    )
    parser.add_argument(
        "--ext-sizes",
        help=(
            "After the roundtrip traffic, submit external messages of these bag-of-cells "
            "sizes (comma separated) through a native and a Rust full node and validator"
        ),
    )
    parser.add_argument(
        "--plumtree-diagnostics",
        action="store_true",
        help="Every Rust node logs its Plumtree pushes and accepted parts",
    )
    parser.add_argument(
        "--cpp-verbosity",
        type=int,
        default=3,
        help="Native validator log verbosity (4 logs external messages entering the pool)",
    )
    parser.add_argument(
        "--masterchain-creator-history",
        action="store_true",
        help="Recover missed MC creators from native finality witnesses and all endpoint states",
    )
    parser.add_argument(
        "--workchain-creator-history",
        action="store_true",
        help="Check missed creators through authenticated full workchain ancestry",
    )
    args = parser.parse_args()
    args.snapshot = args.snapshot.resolve()
    if args.state_ttl is not None and args.state_ttl <= 0:
        parser.error("--state-ttl takes a positive number of seconds")
    rust_programs = ("rust_node", "validator_preparer", "block_checker")
    if not args.prepare_genesis_only and (
        args.rust_revision is None
        or any(getattr(args, name) is None for name in rust_programs)
    ):
        parser.error(
            "A live run requires the Rust revision, node, validator preparer and block checker"
        )
    for name in rust_programs:
        if (path := getattr(args, name)) is not None:
            setattr(args, name, path.resolve())
    manifest = json.loads((args.snapshot / "manifest.json").read_text())
    args.genesis_profile = args.genesis_profile.resolve()
    profile = json.loads(args.genesis_profile.read_text())
    member_count = matrix_committee_size(profile, args.cpp_count)
    suites = profile.get("validator_consensus_algorithms")
    if suites is not None and (
        profile["cpp_revision"] not in V17_CPP_REVISIONS
        or profile["global_version"] != 17
        or not isinstance(suites, list)
        or len(suites) != member_count
        or any(type(suite) is not int or suite not in (1, 5, 6) for suite in suites)
    ):
        parser.error(
            "The v17 profile requires one supported consensus suite ID per validator"
        )
    if (args.deploy_workchain_account or args.deploy_roundtrip) and (
        member_count != 4
        or args.cpp_count < 1
        or profile.get("global_id") != 3
        # Version 17 is admitted only for the frozen role-matrix, governance
        # and local-network Genesis, so the cross-validation matrix carries
        # real MC/WC message traffic.
        or not (
            profile.get("global_version") == 16
            or (
                profile.get("global_version") == 17
                and (
                    profile.get("role_matrix") is not None
                    or profile.get("performance_window") is not None
                    or profile.get("config_voting") is True
                    or profile.get("economics") == "local-network-v17"
                )
            )
        )
        or profile.get("economics") not in GENESIS_ECONOMICS
        or not args.verify_certificates
        or not args.verify_workchain
    ):
        raise SystemExit(
            "WC deployment requires a four-member isolated local v16 fixture "
            "(or the v17 role matrix) and Final/full states"
        )
    if args.roundtrip_traffic < 0 or args.roundtrip_traffic > 64 or (
        args.roundtrip_traffic and not args.deploy_roundtrip
    ):
        parser.error("--roundtrip-traffic takes 0..64 and requires --deploy-roundtrip")
    if args.config_change and (
        not args.deploy_roundtrip
        or profile.get("config_voting") is not True
        or args.cpp_count < 1
    ):
        parser.error(
            "--config-change requires --deploy-roundtrip, a native member and a config_voting profile"
        )
    if args.contract_corpus and (not args.deploy_roundtrip or args.cpp_count < 1):
        parser.error("--contract-corpus requires --deploy-roundtrip and a native member")
    if args.ext_sizes is not None:
        from ext_size_fixture import parse_sizes

        try:
            parse_sizes(args.ext_sizes)
        except ValueError as error:
            parser.error(f"--ext-sizes: {error}")
        if not args.deploy_roundtrip or args.cpp_count < 1 or args.cpp_count >= member_count:
            parser.error(
                "--ext-sizes requires --deploy-roundtrip, a native member and a Rust member"
            )
    if args.cpp_verbosity < 0 or args.cpp_verbosity > 9:
        parser.error("--cpp-verbosity takes 0..9")
    require_history_scope(args, member_count)
    args.private_observer = private_observer_plan(profile)
    if args.private_observer is not None and not args.prepare_genesis_only and (
        not args.verify_certificates
        or not args.verify_workchain
        or args.workchain_creator_history
        or args.cpp_count not in (1, 2)
        or args.deploy_workchain_account
        or args.deploy_roundtrip
    ):
        raise SystemExit(
            "The private observer case requires certificates and workchain states, "
            "one or two native members and no workchain creator history or workload"
        )
    from protocol_entry import protocol_entry_plan

    args.protocol_entry = protocol_entry_plan(profile)
    if args.protocol_entry is not None and not args.prepare_genesis_only and (
        not args.verify_certificates
        or not args.verify_workchain
        or args.workchain_creator_history
        or not 0 < args.cpp_count < member_count
        or args.deploy_workchain_account
        or args.deploy_roundtrip
    ):
        raise SystemExit(
            "The protocol entry case requires certificates and workchain states, "
            "native and Rust members, and no workchain creator history or workload"
        )
    from role_matrix_fixture import role_matrix_plan

    args.role_matrix = role_matrix_plan(profile, args.cpp_count)
    from leader_window_perf import performance_plan

    args.performance_window = performance_plan(profile, args.cpp_count)
    if args.performance_window is not None and not args.prepare_genesis_only and (
        not args.verify_certificates
        or not args.verify_workchain
        or not args.deploy_roundtrip
    ):
        raise SystemExit(
            "The performance window requires certificates, workchain states and the roundtrip load"
        )
    from adversary_fixture import adversary_plan

    args.adversary_matrix = adversary_plan(profile, args.cpp_count)
    if (
        args.adversary_matrix is not None
        and not args.prepare_genesis_only
        and (not args.verify_certificates or not args.verify_workchain)
    ):
        raise SystemExit(
            "The adversary matrix requires certificates and workchain state checks"
        )
    if (
        args.role_matrix is not None
        and not args.prepare_genesis_only
        and (not args.verify_certificates or not args.verify_workchain)
    ):
        raise SystemExit(
            "The role matrix requires certificates and workchain state checks"
        )
    from isolated_admission_fixture import isolated_admission_plan

    args.isolated_admission = isolated_admission_plan(profile, args.cpp_count)
    if args.isolated_admission is not None and not args.prepare_genesis_only and (
        not args.verify_certificates
        or not args.verify_workchain
        or args.production_rust_node is None
        or args.production_rust_node.resolve() == args.rust_node.resolve()
    ):
        raise SystemExit(
            "Isolated admission requires certificates, workchain states and a separate "
            "--production-rust-node built without the isolated test capability"
        )
    if args.isolated_admission is None and args.production_rust_node is not None:
        parser.error("--production-rust-node is used only by the isolated admission case")
    from weighted_group_fixture import weighted_group_plan

    args.weighted_group = weighted_group_plan(profile, args.cpp_count)
    if (
        args.weighted_group is not None
        and not args.prepare_genesis_only
        and (not args.verify_certificates or not args.verify_workchain)
    ):
        raise SystemExit(
            "The weighted group requires certificates and workchain state checks"
        )
    matrix_weights(profile, args.cpp_count)
    matrix_threshold_plan(profile, args.cpp_count)
    if (
        (member_count != 4 or suites is not None)
        and not args.prepare_genesis_only
        and not (args.verify_certificates and args.verify_workchain)
    ):
        raise SystemExit(
            "The active matrix requires certificates and workchain state checks for this profile"
        )
    if (
        (member_count != 4 or suites is not None)
        and not args.prepare_genesis_only
        and any(
            profile.get(key) is None
            for key in ["expected_zerostate", "expected_workchain_zerostate"]
        )
    ):
        raise SystemExit(
            "Freeze both generated Genesis identities before starting the declared matrix"
        )
    if (
        profile["schema"] != 1
        or profile["cpp_revision"] != manifest["cpp_source_commit"]
    ):
        raise SystemExit("Frozen Genesis profile does not match this baseline")
    require_cpp_baseline(manifest["cpp_source_commit"], profile)
    if args.rust_node is not None:
        if args.rust_revision is None:
            parser.error("--rust-node requires --rust-revision")
        require_rust_revision(args.rust_node, args.rust_revision)
    artifacts = {
        str(path): digest(path)
        for path in [
            args.rust_node,
            args.validator_preparer,
            args.block_checker,
            Path(__file__).with_name("cpp_baseline.py"),
            Path(__file__).with_name("binary_identity.py"),
        ]
        if path is not None
    }
    if args.deploy_roundtrip:
        helper = Path(__file__).with_name("roundtrip_fixture.py")
        artifacts[str(helper)] = digest(helper)
    if args.config_change:
        helper = Path(__file__).with_name("governance_fixture.py")
        artifacts[str(helper)] = digest(helper)
    if args.ext_sizes is not None:
        helper = Path(__file__).with_name("ext_size_fixture.py")
        artifacts[str(helper)] = digest(helper)
    if args.contract_corpus:
        for helper in (
            Path(__file__).with_name("contract_corpus_fixture.py"),
            Path(__file__).with_name("contract-corpus-codes.json"),
            Path(__file__).parents[1] / "conformance" / "local_network_txn_capture.py",
        ):
            artifacts[str(helper)] = digest(helper)
    if args.deploy_workchain_account or args.deploy_roundtrip:
        workload_helper = Path(__file__).with_name("workchain_deployment_fixture.py")
        artifacts[str(workload_helper)] = digest(workload_helper)
    for item in manifest["binaries"]:
        path = args.snapshot / "build" / item["path"]
        if digest(path) != item["sha256"]:
            raise SystemExit(f"C++ snapshot executable changed: {path}")
        artifacts[str(path)] = item["sha256"]
    artifacts[str(args.genesis_profile)] = digest(args.genesis_profile)
    if args.private_observer is not None or args.protocol_entry is not None:
        observer_helper = Path(__file__).with_name("private_observer.py")
        artifacts[str(observer_helper)] = digest(observer_helper)
    if args.protocol_entry is not None:
        entry_helper = Path(__file__).with_name("protocol_entry.py")
        artifacts[str(entry_helper)] = digest(entry_helper)
    if args.workchain_creator_history:
        history_helper = Path(__file__).with_name("workchain_history_fixture.py")
        artifacts[str(history_helper)] = digest(history_helper)
    if args.masterchain_creator_history:
        mc_helper = Path(__file__).with_name("masterchain_history.py")
        artifacts[str(mc_helper)] = digest(mc_helper)
    helper = Path(__file__).with_name("quorum_profile.py")
    artifacts[str(helper)] = digest(helper)
    if args.adversary_matrix is not None:
        for name in [
            "adversary_fixture.py",
            "role_matrix_fixture.py",
            "network_faults.py",
            "resigned_signature.py",
            "publication_capture.py",
            "wire_fault_fixture.py",
        ]:
            helper = Path(__file__).with_name(name)
            artifacts[str(helper)] = digest(helper)
    if args.isolated_admission is not None:
        helper = Path(__file__).with_name("isolated_admission_fixture.py")
        artifacts[str(helper)] = digest(helper)
        artifacts[str(args.production_rust_node)] = digest(args.production_rust_node)
    if args.role_matrix is not None:
        role_helper = Path(__file__).with_name("role_matrix_fixture.py")
        artifacts[str(role_helper)] = digest(role_helper)
    if args.performance_window is not None:
        for name in ["leader_window_perf.py", "role_matrix_fixture.py"]:
            helper = Path(__file__).with_name(name)
            artifacts[str(helper)] = digest(helper)
    if args.weighted_group is not None:
        for name in ["weighted_group_fixture.py", "role_matrix_fixture.py"]:
            helper = Path(__file__).with_name(name)
            artifacts[str(helper)] = digest(helper)
    if profile.get("threshold_fault") is not None:
        fault_helper = Path(__file__).with_name("threshold_fault_fixture.py")
        artifacts[str(fault_helper)] = digest(fault_helper)
        recovery_helper = Path(__file__).with_name("rotation_fixture.py")
        artifacts[str(recovery_helper)] = digest(recovery_helper)
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    write(
        root / "source.json",
        {
            "cpp_snapshot": manifest,
            "rust_revision": args.rust_revision,
            "artifacts": artifacts,
            "driver_sha256": digest(Path(__file__)),
            "command": sys.argv,
            "genesis_profile": profile,
            "genesis_profile_sha256": digest(args.genesis_profile),
        },
    )
    try:
        result = asyncio.run(run(args, root, args.snapshot, artifacts))
    except BaseException as error:
        write(
            root / "result.json",
            {
                "status": "failed",
                "error_type": type(error).__name__,
                "error": str(error),
            },
        )
        raise
    else:
        write(root / "result.json", result)


if __name__ == "__main__":
    main()
