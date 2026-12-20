"""Verify finite signer expiry without renewing the original authority."""

import hashlib
import json
from pathlib import Path

from scenario_matrix import member_id, require_fields

EXPIRIES = frozenset({"signer-expiry", "expired-member-restart"})


def live_authority_hashes(bindings, recovery, passive):
    """Expected live hashes: only the explicit unsigned conversion may change config."""
    if not passive:
        return dict(bindings)
    conversion = recovery.get("unsigned_configuration")
    if not isinstance(conversion, dict):
        raise TypeError("Expired restart lacks its explicit unsigned conversion")
    configs = [path for path in bindings if Path(path).name == "config.json"]
    if (
        len(configs) != 1
        or conversion.get("signing_configuration_removed") is not True
        or conversion.get("before_sha256") != bindings[configs[0]]
        or not isinstance(conversion.get("after_sha256"), str)
        or conversion["after_sha256"] == conversion["before_sha256"]
    ):
        raise ValueError("Unsigned conversion does not bind the original configuration")
    return {**bindings, configs[0]: conversion["after_sha256"]}


def check_expiry_evidence(runtime, receipt, recovery, *, passive=False):
    if not isinstance(receipt, dict):
        raise TypeError("Missing natural expiry receipt")
    require_fields(
        receipt,
        {
            "phase": "expired_member_restarted_without_signing"
            if passive
            else "recovered_with_peer_still_expired",
            "manual_database_repair": False,
            "clock_adjusted": False,
            "authority_unchanged": not passive,
            "post_expiry_all_six_states_match": True,
        },
    )
    if passive:
        require_fields(
            receipt,
            {"explicit_unsigned_configuration": True, "key_files_unchanged": True},
        )
    plan = receipt["plan"]
    require_fields(
        plan,
        {
            "member": 5,
            "interrupted_member": 5 if passive else 2,
            "quorum_weight": 46,
            "total_weight": 68,
            "surviving_weight_during_interruption": 51 if passive else 34,
            "surviving_weight_after_restart": 51,
        },
    )
    expiry = plan.get("expire_at")
    observed = receipt.get("observed_at_unix")
    if (
        type(expiry) is not int
        or type(observed) not in (int, float)
        or not observed >= expiry
    ):
        raise ValueError("Signer refusal was not observed after finite expiry")
    elapsed, limit = (
        receipt.get("elapsed_seconds"),
        receipt.get("recovery_limit_seconds"),
    )
    if (
        type(limit) not in (int, float)
        or limit != 180
        or type(elapsed) not in (int, float)
        or not 0 <= elapsed <= 180
    ):
        raise ValueError("Signer expiry exceeded original budget")
    directory = runtime / "signer-expiry"
    profile = json.loads((directory / "original-profile.json").read_text())
    schedule = json.loads((directory / "original-schedule.json").read_text())
    if (
        profile["expire_at"] != expiry
        or schedule["expire_at"] != expiry
        or profile["session"] != receipt["session"]
        or profile["validator"] != hashlib.sha256(b"n6-validator-id-5").hexdigest()
    ):
        raise ValueError("Signer authority differs from original finite expiry")
    bindings = receipt.get("authority_file_hashes", {})
    if len(bindings) != 3:
        raise ValueError("Missing original authority bindings")
    for path, digest in live_authority_hashes(bindings, recovery, passive).items():
        if hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest:
            raise ValueError("Signer authority changed after observation")
    certificates = receipt.get("post_expiry_certificates", [])
    survivors = {member_id(i) for i in (0, 2, 4)}
    if not certificates or any(
        c.get("final_certificate_checked") is not True
        or set(c.get("validator_ids", [])) != survivors
        or len(c["validator_ids"]) != 3
        or c.get("verified_weight") != 51
        for c in certificates
    ):
        raise ValueError("Post-expiry finality contains an expired signer")
    if not receipt.get("last_checkpoint") or receipt["last_checkpoint"] != recovery.get(
        "last_checkpoint"
    ):
        raise ValueError("Expiry recovery checkpoint differs")
    expected = f"Session {receipt['session']} broadcast_vote: failed to sign vote: "
    if receipt.get("refusal_line") not in (
        expected + "signing generation expired and retired",
        expected + "signing journal stopped/retired",
        expected + "Retired recovery has no signing or voting authority",
    ):
        raise ValueError("Signing refusal belongs to a different session")
    if "signing generation expired and retired" not in receipt.get(
        "expiry_line", ""
    ) and not (
        receipt.get("authority_kind") == "configured_pq_custody"
        and receipt.get("expiry_line") == receipt.get("refusal_line")
        and receipt.get("refusal_line")
        == expected + "Retired recovery has no signing or voting authority"
    ):
        raise ValueError("Missing natural signing expiry observation")
    if passive:
        require_fields(receipt, {"old_process_replaced": True})
        if (
            receipt.get("new_pid") != recovery.get("new_process", {}).get("pid")
            or receipt.get("new_pid") == receipt.get("pid")
            or receipt.get("new_start_ticks")
            != recovery.get("new_process", {}).get("start_ticks")
        ):
            raise ValueError("Expired full node process differs")
    else:
        require_fields(receipt, {"same_expired_process": True})


def check_expiry_raw_witness(runtime, receipt):
    directory = runtime / "signer-expiry"
    sample = Path(receipt["post_expiry_sample"])
    if not sample.resolve().is_relative_to(directory.resolve()):
        raise ValueError("Expiry witness is outside its owned evidence directory")
    checked = json.loads((sample / "checked.json").read_text())
    if checked.get("block") != receipt.get("post_expiry_block") or checked.get(
        "verified_final_certificates"
    ) != receipt.get("post_expiry_certificates"):
        raise ValueError("Expiry certificate differs from native checked witness")
    if (
        type(checked.get("gen_utime")) is not int
        or checked["gen_utime"] <= receipt["plan"]["expire_at"] + 4
        or checked.get("key_block") is not False
        or not checked.get("verified_governing_key_blocks")
    ):
        raise ValueError("Expiry witness predates the authorized survivor finality")
    offset = receipt.get("log_offset")
    if type(offset) is not int or offset < 0:
        raise ValueError("Missing original expiry log offset")
    log = runtime / "rust-5/node.log"
    with log.open("rb") as stream:
        if stream.seek(0, 2) < offset:
            raise ValueError("Expiry log was truncated")
        stream.seek(offset)
        lines = stream.read().decode(errors="replace").splitlines()
    if receipt["expiry_line"] not in lines or receipt["refusal_line"] not in lines:
        raise ValueError("Expiry refusal is absent from the original process log")


def check_unsigned_custody_copies(runtime, receipt, conversion):
    """The original custody remains bound through the saved pre-conversion bytes."""
    directory = runtime / "signer-expiry"
    owned = (runtime / "rust-5").resolve()
    evidence = runtime / "recovery/unsigned-configuration"
    before_raw = (evidence / "config-before.json").read_bytes()
    after_raw = (evidence / "config-after.json").read_bytes()
    live = owned / "config.json"
    bindings = receipt["authority_file_hashes"]

    def sha(raw):
        return hashlib.sha256(raw).hexdigest()

    if (
        sha(before_raw) != conversion.get("before_sha256")
        or bindings.get(str(live)) != conversion.get("before_sha256")
        or sha(after_raw) != conversion.get("after_sha256")
        or sha(live.read_bytes()) != conversion.get("after_sha256")
    ):
        raise ValueError("Unsigned conversion bytes differ from the bound configuration")
    before, after = json.loads(before_raw), json.loads(after_raw)
    removed = {"pq_consensus", "validator_keys"}
    if (
        conversion.get("removed_fields") != sorted(removed)
        or not before.get("pq_consensus")
        or removed & set(after)
        or after != {k: v for k, v in before.items() if k not in removed}
    ):
        raise ValueError("Unsigned conversion changed more than the signing fields")
    if (
        json.loads((directory / "original-custody.json").read_text())
        != before["pq_consensus"]
        or (directory / "original-validator-prepared.json").read_bytes()
        != (owned / "validator-prepared.json").read_bytes()
    ):
        raise ValueError("Saved custody authority differs from original")
    profile = json.loads((directory / "original-profile.json").read_text())
    loaded = receipt.get("custody_loaded_line")
    if (
        profile.get("kind") != "configured_pq_custody"
        or profile.get("loaded_line") != loaded
        or profile.get("authority_file_hashes") != bindings
        or profile.get("session") != receipt["session"]
        or loaded not in (owned / "node.log").read_text(errors="replace").splitlines()
    ):
        raise ValueError("Custody public summary differs from bound authority")
    selected = json.loads((directory / "selected-runtime.json").read_text())
    if (
        selected.get("session") != receipt["session"]
        or selected.get("shard_workchain") != -1
        or selected.get("role") != "validator"
    ):
        raise ValueError("Custody runtime differs from original signer")


def check_expiry_authority_copies(runtime, receipt, recovery=None):
    directory = runtime / "signer-expiry"
    owned = (runtime / "rust-5").resolve()
    bindings = receipt["authority_file_hashes"]
    conversion = (recovery or {}).get("unsigned_configuration")
    if conversion is not None:
        if receipt.get("authority_kind") != "configured_pq_custody":
            raise ValueError("Unsigned conversion requires configured custody")
        check_unsigned_custody_copies(runtime, receipt, conversion)
        return
    if receipt.get("authority_kind") == "configured_pq_custody":
        from custody_expiry_authority import capture_custody_authority

        authority = capture_custody_authority(owned, receipt["plan"]["expire_at"])
        if authority["authority_file_hashes"] != bindings or authority[
            "loaded_line"
        ] != receipt.get("custody_loaded_line"):
            raise ValueError("Original custody authority binding differs")
        if (
            json.loads((directory / "original-custody.json").read_text())
            != json.loads((owned / "config.json").read_text())["pq_consensus"]
            or (directory / "original-validator-prepared.json").read_bytes()
            != (owned / "validator-prepared.json").read_bytes()
        ):
            raise ValueError("Saved custody authority differs from original")
        profile = json.loads((directory / "original-profile.json").read_text())
        if profile != {**authority, "session": receipt["session"]}:
            raise ValueError("Custody public summary differs from bound authority")
        selected = json.loads((directory / "selected-runtime.json").read_text())
        if (
            selected.get("session") != receipt["session"]
            or selected.get("shard_workchain") != -1
            or selected.get("role") != "validator"
        ):
            raise ValueError("Custody runtime differs from original signer")
        return
    expected = {
        "isolated-signing.json",
        "isolated-signing-schedule.json",
        "validator-prepared.json",
    }
    if len(bindings) != 3 or {Path(path).name for path in bindings} != expected:
        raise ValueError("Expiry authority bindings name different files")
    for path, digest in bindings.items():
        live = Path(path)
        if not live.resolve().is_relative_to(owned):
            raise ValueError("Expiry authority is outside the original member")
        if hashlib.sha256(live.read_bytes()).hexdigest() != digest:
            raise ValueError("Expiry authority differs from the original binding")
        saved = {
            "isolated-signing.json": "original-profile.json",
            "isolated-signing-schedule.json": "original-schedule.json",
        }.get(live.name)
        if (
            saved
            and hashlib.sha256((directory / saved).read_bytes()).hexdigest() != digest
        ):
            raise ValueError("Saved expiry authority differs from the bound live file")
    selected = json.loads((directory / "selected-runtime.json").read_text())
    if (
        selected.get("session") != receipt["session"]
        or selected.get("shard_workchain") != -1
        or selected.get("role") != "validator"
    ):
        raise ValueError("Expiry runtime does not bind the original MC signer")


def expiry_arguments(name, packet_library, cleanup_library=None):
    if name not in ("signer-expiry", "expired-member-restart"):
        raise ValueError("Unknown expiry scenario")
    member = "5" if name == "expired-member-restart" else "2"
    args = [
        "--interrupt-rust-member",
        member,
        "--partition-restart",
        "--network-fault-seconds",
        "12",
        "--socket-mark-library",
        str(packet_library),
        "--signer-expiry-member",
        "5",
    ]
    if name == "signer-expiry":
        return args + ["--recovery-below-quorum"]
    if cleanup_library is None:
        raise ValueError("Expired member restart requires the intent cleanup library")
    # Expired-only custody refuses startup in the reference, so the stopped
    # member is explicitly converted to unsigned configuration on its original
    # database; an Approval-bearing WC output set must be retained and proven.
    return args + [
        "--expired-member-restart",
        "--unsigned-original-recovery",
        "--intent-cleanup-library",
        str(cleanup_library),
        "--unsigned-workchain-originals",
        "--require-workchain-approval",
    ]


def cleanup_artifacts(args, source):
    """Bind the intent cleanup library to its exact C source and build record."""
    from scenario_packet import file_hash

    library = getattr(args, "intent_cleanup_library", None)
    record = getattr(args, "intent_cleanup_build_record", None)
    if library is None or record is None:
        raise ValueError(
            "Expired member restart requires the cleanup library and build record"
        )
    build = json.loads(record.read_text())
    native = source.parents[1] / "rtos/src/tests/intent_cleanup_fault.c"
    if (
        Path(build["source"]).resolve() != native.resolve()
        or Path(build["library"]).resolve() != library.resolve()
    ):
        raise ValueError("Cleanup build record names different source or library")
    for path, meta in (
        (native, build["source_meta"]),
        (library, build["library_meta"]),
    ):
        if path.stat().st_size != meta["bytes"] or file_hash(path) != meta["sha256"]:
            raise ValueError("Cleanup native source/library differs from build receipt")
    return [native, library, record]


def check_expired_full_node_witness(runtime, receipt, recovery):
    """The unsigned original-DB node follows survivor finality without signing."""
    observation = recovery.get("expired_full_node")
    if (
        not isinstance(observation, dict)
        or receipt.get("full_node_observation") != observation
    ):
        raise ValueError("Expired full-node observations differ")
    require_fields(
        observation,
        {
            "member": 5,
            "required_observation_seconds": 12,
            "signing_authority_restored": False,
        },
    )
    if (
        observation.get("expire_at") != receipt["plan"]["expire_at"]
        or recovery.get("original_obligations_authenticated_and_cleaned") is not True
    ):
        raise ValueError(
            "Expired full node changed authority or left original obligations unproven"
        )
    samples = observation.get("samples", [])
    if len(samples) < 3:
        raise ValueError("Expired full node needs three progressing samples")
    survivors = {member_id(i) for i in (0, 2, 4)}
    previous = None
    for sample in samples:
        elapsed = sample.get("elapsed_seconds")
        if type(elapsed) not in (int, float) or not 0 <= elapsed <= 180:
            raise ValueError("Expired full-node observation omitted elapsed time")
        directory = Path(sample["sample_directory"])
        if not directory.resolve().is_relative_to((runtime / "recovery").resolve()):
            raise ValueError("Expired full-node sample is outside original recovery")
        checked = json.loads((directory / "checked-with-workchain.json").read_text())
        wc = checked["workchain_check"]
        if (
            checked.get("block") != sample["block"]
            or wc.get("block") != sample["workchain"]
        ):
            raise ValueError("Expired full-node blocks differ from checked witnesses")
        if (
            checked.get("created_by") not in survivors
            or wc.get("created_by") not in survivors
            or wc.get("all_four_states_match_block_update") is not True
            or wc.get("masterchain_anchor_checked") is not True
        ):
            raise ValueError(
                "Expired member regained creator role or lost anchored state"
            )
        certificates = checked.get("verified_final_certificates", [])
        if not certificates or any(
            c.get("final_certificate_checked") is not True
            or len(c.get("validator_ids", [])) != 3
            or set(c["validator_ids"]) != survivors
            or c.get("verified_weight") != 51
            for c in certificates
        ):
            raise ValueError("Expired member regained certificate vote")
        if (
            checked["gen_utime"] <= recovery["restarted_at_unix"]
            or wc["gen_utime"] <= recovery["restarted_at_unix"]
        ):
            raise ValueError("Expired full-node sample predates restart")
        if previous and (
            sample["block"]["seqno"] <= previous["block"]["seqno"]
            or elapsed < previous["elapsed_seconds"]
        ):
            raise ValueError("Expired full-node samples did not progress")
        previous = sample
    if (
        samples[-1]["elapsed_seconds"] - samples[0]["elapsed_seconds"] < 12
        or samples[-1]["workchain"]["seqno"] <= samples[0]["workchain"]["seqno"]
    ):
        raise ValueError("Expired full-node observation was shortened")
    log = (runtime / "rust-5/node-restart.log").read_text(errors="replace")
    if any(
        "ValidatorGroup::on_generate_slot:" in line and "Collation successful" in line
        for line in log.splitlines()
    ):
        raise ValueError("Unsigned recovered member collated a candidate")


def check_unsigned_recovery_components(partition, recovery, expiry):
    """Partitioned SIGKILL/restart, frozen sealed frontier and unsigned conversion."""
    from scenario_restart import check_restart_partition

    check_restart_partition(
        "partition-restart-member5", partition, recovery, expired_member=True
    )
    require_fields(
        recovery,
        {"original_obligations_authenticated_and_cleaned": True},
    )
    conversion = recovery.get("unsigned_configuration")
    if not isinstance(conversion, dict):
        raise TypeError("Missing explicit unsigned conversion receipt")
    require_fields(
        conversion,
        {
            "mode": "explicit_unsigned_original_database",
            "hash_encoding": "original_file_bytes",
            "removed_fields": ["pq_consensus", "validator_keys"],
            "all_other_fields_unchanged": True,
            "signing_configuration_removed": True,
            "original_config_unchanged": False,
        },
    )
    stop = recovery.get("sealed_frontier_stop")
    if not isinstance(stop, dict):
        raise TypeError("Missing sealed-frontier stop receipt")
    require_fields(stop, {"all_pending_intents_sealed": True})
    pending = stop.get("pending_intents")
    count = recovery.get("pre_restart_pending_intent_count")
    if (
        not isinstance(pending, list)
        or type(count) is not int
        or not 1 <= count <= 1024
        or len(pending) != count
        or type(stop.get("attempts")) is not int
        or stop["attempts"] < 1
    ):
        raise ValueError("Stopped frontier differs from the captured obligations")
    start = partition.get("budget_started_at_unix")
    if (
        type(start) not in (int, float)
        or not start > 0
        or start != expiry.get("budget_started_at_unix")
    ):
        raise ValueError("Expiry and restart must share the original budget")
    if expiry.get("cleanup_capture_before_expiry") is not True:
        raise ValueError("Retained output set was not captured before natural expiry")


def check_unsigned_recovery_evidence(runtime, recovery):
    """Recheck retained bytes, the WC Approval selection and native proofs."""
    count = recovery["pre_restart_pending_intent_count"]
    intents = json.loads(
        (runtime / "recovery/original-intents/receipt.json").read_text()
    )
    if intents.get("count") != count or len(intents.get("records", [])) != count:
        raise ValueError("Captured original frontier count differs")
    if sorted(r["path"] for r in intents["records"]) != sorted(
        recovery["sealed_frontier_stop"]["pending_intents"]
    ):
        raise ValueError("Captured frontier differs from the frozen process frontier")
    approval = False
    for record in intents["records"]:
        sealed = record.get("sealed_outputs")
        if not sealed or not sealed.get("record", {}).get("outputs"):
            raise ValueError("Captured obligation lacks its sealed output set")
        approval |= any(not o["is_final"] for o in sealed["record"]["outputs"])
    if not approval:
        raise ValueError("No retained original Approval obligation")
    selection = json.loads(
        (runtime / "recovery/wc-input-selection.json").read_text()
    )
    if (
        selection.get("contains_approval") is not True
        or selection.get("original_sets") != count
        or selection.get("original_pid") != recovery["old_process"]["pid"]
    ):
        raise ValueError("WC input selection differs from the original frontier")
    checked = json.loads(
        (
            runtime / "recovery/original-accepted/original-obligations-checked.json"
        ).read_text()
    )
    require_fields(
        checked,
        {
            "original_sets_checked": count,
            "original_pending_and_output_paths_absent": True,
            "unsigned_configuration_unchanged": True,
            "original_database_directory_unchanged": True,
        },
    )
    for ordinal, record in enumerate(intents["records"]):
        expected = len(record["sealed_outputs"]["record"]["outputs"])
        proofs = checked["outputs"][ordinal]
        if not isinstance(proofs, list) or len(proofs) != expected:
            raise ValueError("Native proofs do not cover the complete output set")
        if record["record"].get("workchain") == 0:
            receipt = json.loads(
                (
                    runtime / f"recovery/original-accepted/{ordinal}/receipt.json"
                ).read_text()
            )
            require_fields(
                receipt,
                {
                    "outputs_checked": expected,
                    "exact_final_trigger_and_complete_set_checked": True,
                },
            )
            for proof in proofs:
                wc = proof.get("workchain_check", {})
                if (
                    wc.get("all_declared_states_match_block_update") is not True
                    or wc.get("masterchain_anchor_checked") is not True
                    or wc.get("block_file_cell_and_header_checked") is not True
                ):
                    raise ValueError("Original WC output lacks a native proof")
