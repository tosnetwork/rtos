"""Natural custody expiry on one owned active peer, sharing the restart budget."""

import asyncio
import base64
import json
import re
import time
from pathlib import Path

from mixed_matrix import (
    child_checked,
    cpp_block,
    cpp_certificate,
    digest,
    identity,
    native_state,
    rpc,
    write,
)
from quorum_profile import check_committee_weights
from runtime_manifest_observer import read_starting_manifest


def expiry_plan(profile, args):
    member = getattr(args, "signer_expiry_member", None)
    passive = getattr(args, "expired_member_restart", False)
    if member is None:
        if passive:
            raise ValueError(
                "Expired member restart requires its explicit finite expiry"
            )
        return None
    if passive:
        ack_case = args.source_ack_partition_restart and args.source_ack_fault in [
            "sync-eio",
            "write-enospc",
        ]
        node_io_case = (
            bool(getattr(args, "publication_io_library", None))
            and getattr(args, "partition_restart", False)
            and bool(getattr(args, "source_retention_cut_library", None))
            and getattr(args, "source_retention_cut_point", None) == "after-fsync"
            and not args.source_ack_partition_restart
            and args.source_ack_fault is None
        )
        cleanup_case = (
            getattr(args, "unsigned_original_recovery", False)
            and bool(getattr(args, "intent_cleanup_library", None))
            and getattr(args, "partition_restart", False)
            and not args.source_ack_partition_restart
            and args.source_ack_fault is None
        )
        if (
            member != 5
            or args.interrupt_rust_member != 5
            or args.recovery_below_quorum
            or not (ack_case or node_io_case or cleanup_case)
        ):
            raise ValueError(
                "Expired member restart requires member5 explicit ACK or node-body IO/partition restart with surviving quorum"
            )
    elif (
        member != 5
        or args.interrupt_rust_member != 2
        or not getattr(args, "partition_restart", False)
        or args.source_ack_partition_restart
        or not args.recovery_below_quorum
        or args.source_ack_fault is not None
    ):
        raise ValueError(
            "Signer expiry requires member5 expiry and member2 partition restart without propagation ACK injection"
        )
    if any(
        profile.get(k)
        for k in ["weighted_quorum_pause", "initial_probe_pause", "observer_budget"]
    ):
        raise ValueError(
            "Signer expiry requires its separate declared availability case"
        )
    from quorum_profile import epoch_weights

    if epoch_weights(profile, "successor_weights", [0, 2, 4, 5]) != {
        i: 17 for i in [0, 2, 4, 5]
    }:
        raise ValueError(
            "Signer expiry combination requires the original equal-weight committee"
        )
    return {
        "member": 5,
        "expire_at": profile["genesis_time"] + profile["activation_delay"] + 50,
        "interrupted_member": 5 if passive else 2,
        "quorum_weight": 46,
        "total_weight": 68,
        "surviving_weight_during_interruption": 51 if passive else 34,
        "surviving_weight_after_restart": 51,
    }


class SignerExpiryRuntimePending(RuntimeError):
    """The exact certified current runtime is still starting."""


class SignerExpiry:
    def __init__(self, args, root, node, checkpoint):
        self.args = args
        self.root = root
        self.node = node
        self.directory = root / "signer-expiry"
        now = time.monotonic()
        now_unix = time.time()
        anchor = getattr(args, "signer_expiry_observation_start", None)
        if anchor is None:
            anchor = (now, now_unix)
            args.signer_expiry_observation_start = anchor
        self.started, self.started_unix = anchor
        self.deadline = self.started + args.recovery_timeout
        self.plan = args.signer_expiry_plan
        if now_unix >= self.plan["expire_at"]:
            raise RuntimeError(
                "Signer expiry must be observed from a live pre-expiry session"
            )
        if now >= self.deadline:
            raise TimeoutError("Signer expiry exceeded the original recovery deadline")
        session = base64.b64decode(
            checkpoint["verified_final_certificates"][0]["session_id"], validate=True
        ).hex()
        candidates = []
        for path in (node["directory"] / "node_db/catchains/consensus/v2").glob(
            "*/session-runtime.json"
        ):
            value = read_starting_manifest(path)
            if value is None:
                continue
            if (
                value["session"] == session
                and value["shard_workchain"] == -1
                and value["role"] == "validator"
            ):
                candidates.append(path)
        if not candidates:
            raise SignerExpiryRuntimePending(
                "Signer expiry needs the exact current active MC runtime"
            )
        if len(candidates) != 1:
            raise RuntimeError(
                "Signer expiry needs the exact current active MC runtime"
            )
        runtime = candidates[0]
        from custody_expiry_authority import capture_custody_authority

        authority = capture_custody_authority(node["directory"], self.plan["expire_at"])
        self.bindings = authority["authority_file_hashes"]
        self.session = session
        self.pid = node["process"].pid
        self.ticks = node["start_ticks"]
        self.log = node["directory"] / "node.log"
        self.offset = self.log.stat().st_size
        cleanup_runtime = runtime
        if getattr(args, "unsigned_workchain_originals", False):
            from publication_capture_arm import CaptureSessionPending, arm_capture

            try:
                arm_capture(
                    node["directory"],
                    checkpoint,
                    root / "wc-publication-capture",
                    self.pid,
                )
            except CaptureSessionPending as error:
                raise SignerExpiryRuntimePending(str(error)) from error
            armed = json.loads((root / "wc-publication-capture/arm.json").read_text())
            cleanup_runtime = Path(armed["runtime"])
        self.directory.mkdir()
        (self.directory / "selected-runtime.json").write_bytes(runtime.read_bytes())
        write(
            self.directory / "original-custody.json",
            json.loads((node["directory"] / "config.json").read_text())["pq_consensus"],
        )
        (self.directory / "original-validator-prepared.json").write_bytes(
            (node["directory"] / "validator-prepared.json").read_bytes()
        )
        # Public summaries retain the receipt interface; raw authority is the
        # original config/preparer and loaded custody identity, not these summaries.
        write(
            self.directory / "original-profile.json", {**authority, "session": session}
        )
        write(
            self.directory / "original-schedule.json",
            {"kind": authority["kind"], "expire_at": authority["expire_at"]},
        )
        self.receipt = {
            "phase": "waiting_for_natural_expiry",
            "authority_kind": authority["kind"],
            "custody_loaded_line": authority["loaded_line"],
            "plan": self.plan,
            "session": session,
            "pid": self.pid,
            "start_ticks": self.ticks,
            "budget_started_at_unix": self.started_unix,
            "recovery_limit_seconds": args.recovery_timeout,
            "authority_file_hashes": self.bindings,
            "manual_database_repair": False,
            "clock_adjusted": False,
            "log_offset": self.offset,
        }
        self.save()
        if getattr(args, "unsigned_original_recovery", False):
            # An Approval-required run retains only an output set carrying an
            # Approval obligation; the library deletes Final-only sets.
            mode = (
                "approval\n"
                if getattr(args, "require_workchain_approval", False)
                else ""
            )
            (root / "intent-cleanup/selector").write_text(
                f"{self.pid}\n{cleanup_runtime.parent / 'finality-intents/outputs-v1'}\n"
                + mode
            )

    def alive(self):
        if (
            self.node["process"].returncode is not None
            or Path(f"/proc/{self.pid}/stat").read_text().split()[21] != self.ticks
        ):
            raise RuntimeError("Expiring peer changed or exited")
        if any(digest(Path(p)) != h for p, h in self.bindings.items()):
            raise RuntimeError("Signer expiry authority changed")
        if time.monotonic() >= self.deadline:
            raise TimeoutError("Signer expiry exceeded the original recovery deadline")

    def save(self):
        self.receipt["elapsed_seconds"] = time.monotonic() - self.started
        write(self.directory / "receipt.json", self.receipt)

    async def qualify(
        self,
        args,
        nodes,
        endpoints,
        lite_configs,
        zero,
        governing,
        checkpoint,
        member_id,
    ):
        while True:
            self.alive()
            if getattr(self.args, "unsigned_original_recovery", False):
                captured = self.root / "intent-cleanup/captured"
                if (
                    captured.exists()
                    and "cleanup_capture_observed_at_unix" not in self.receipt
                ):
                    if getattr(self.args, "unsigned_workchain_originals", False):
                        (self.root / "wc-publication-capture/selector").unlink()
                    observed = time.time()
                    self.receipt["cleanup_capture_observed_at_unix"] = observed
                    self.receipt["cleanup_capture_before_expiry"] = (
                        observed < self.plan["expire_at"]
                    )
                    self.save()
            with self.log.open("rb") as stream:
                stream.seek(self.offset)
                text = stream.read().decode(errors="replace")
            expiry = next(
                (
                    l
                    for l in text.splitlines()
                    if "signing generation expired and retired" in l
                ),
                None,
            )
            refusal = re.search(
                r"^Session "
                + self.session
                + r" broadcast_vote: failed to sign vote: (?:signing generation expired and retired|signing journal stopped/retired|Retired recovery has no signing or voting authority)$",
                text,
                re.MULTILINE,
            )
            if refusal and not expiry:
                # Production custody can retire the group before another signer
                # call. Its exact-session refusal, after the original finite
                # deadline, is checked with unchanged authority and finality below.
                expiry = refusal.group(0)
            if time.time() >= self.plan["expire_at"] and expiry and refusal:
                self.receipt.update(
                    phase="refusal_observed",
                    observed_at_unix=time.time(),
                    expiry_line=expiry,
                    refusal_line=refusal.group(0),
                )
                self.save()
                break
            await asyncio.sleep(min(0.1, max(0, self.deadline - time.monotonic())))
        histories = [{} for _ in nodes]
        floor = checkpoint["block"]["seqno"]
        while True:
            self.alive()
            replies = await asyncio.wait_for(
                asyncio.gather(
                    *(
                        asyncio.to_thread(rpc, url, "getMasterchainInfo")
                        for url in endpoints
                    )
                ),
                self.deadline - time.monotonic(),
            )
            for i, info in enumerate(replies):
                if identity(info["init"]) != identity(zero):
                    raise RuntimeError("Expiry witness endpoint changed Genesis")
                histories[i][identity(info["last"])] = info
                if len(histories[i]) > 512:
                    del histories[i][next(iter(histories[i]))]
            common = set.intersection(*(set(h) for h in histories))
            keys = [k for k in common if k[2] > floor]
            if not keys:
                await asyncio.sleep(0.2)
                continue
            key = max(keys, key=lambda k: k[2])
            floor = key[2]
            infos = {i: h[key] for i, h in enumerate(histories)}
            if len({x["state_root_hash"] for x in infos.values()}) != 1:
                raise RuntimeError("Expiry witness applied states disagree")
            target = self.directory / f"expired-{floor}"
            target.mkdir()
            block = infos[0]["last"]
            proof = await cpp_certificate(args.snapshot, nodes[0], zero, block, target)
            sample = {
                "zerostate": zero,
                "reference": infos[0],
                "comparison": infos[2],
                "all_references": infos,
                "block": await cpp_block(args.snapshot, nodes[0], block, target),
                "masterchain_state": await native_state(
                    args.snapshot, lite_configs[0], "cpp-0", block, target / "mc-state"
                ),
                "certificates": [proof],
                "governing_key_block": {**governing, "certificates": [proof]},
            }
            write(target / "sample.json", sample)
            await child_checked(
                [args.block_checker, target / "sample.json", target / "checked.json"],
                target / "checker.log",
            )
            checked = json.loads((target / "checked.json").read_text())
            check_committee_weights(checked, {i: 17 for i in [0, 2, 4, 5]}, member_id)
            if checked["gen_utime"] <= self.plan["expire_at"] + 4:
                continue
            if not checked["verified_governing_key_blocks"] or checked["key_block"]:
                raise RuntimeError("Expiry witness lacks successor finality")
            if not checked["verified_final_certificates"] or any(
                set(cert["validator_ids"]) != {member_id(i) for i in [0, 2, 4]}
                or cert["verified_weight"] != 51
                for cert in checked["verified_final_certificates"]
            ):
                raise RuntimeError(
                    "Post-expiry finality did not use exactly the three authorized survivors"
                )
            self.receipt.update(
                phase="qualified_before_interruption",
                post_expiry_sample=str(target),
                post_expiry_block=checked["block"],
                post_expiry_certificates=checked["verified_final_certificates"],
                post_expiry_all_six_states_match=True,
            )
            self.save()
            return checked

    async def complete(self, recovered):
        if getattr(self.args, "expired_member_restart", False):
            if self.receipt["phase"] != "qualified_before_interruption":
                raise RuntimeError(
                    "Expired restart lacks qualified natural expiry evidence"
                )
            process = self.node["process"]
            ticks = self.node["start_ticks"]
            if (
                process.pid == self.pid
                or process.returncode is not None
                or Path(f"/proc/{process.pid}/stat").read_text().split()[21] != ticks
            ):
                raise RuntimeError(
                    "Expired full node did not remain alive as a new process"
                )
            if time.monotonic() >= self.deadline:
                raise TimeoutError(
                    "Expired restart exceeded the original recovery deadline"
                )
            unsigned = getattr(self.args, "unsigned_original_recovery", False)
            expected = dict(self.bindings)
            if unsigned:
                configuration = recovered.get("unsigned_configuration", {})
                if not recovered.get("original_obligations_authenticated_and_cleaned"):
                    raise RuntimeError(
                        "Unsigned restart lacks authenticated original obligations"
                    )
                config_path = str(self.node["directory"] / "config.json")
                if config_path not in expected or not configuration.get(
                    "signing_configuration_removed"
                ):
                    raise RuntimeError(
                        "Unsigned restart lacks the original configuration binding"
                    )
                if configuration.get("before_sha256") != expected[config_path]:
                    raise RuntimeError(
                        "Unsigned conversion changed the original configuration binding"
                    )
                expected[config_path] = configuration["after_sha256"]
            if any(digest(Path(p)) != h for p, h in expected.items()):
                raise RuntimeError(
                    "Expired restart changed signing authority outside the explicit configuration conversion"
                )
            self.receipt.update(
                phase="expired_member_restarted_without_signing",
                new_pid=process.pid,
                new_start_ticks=ticks,
                last_checkpoint=recovered["last_checkpoint"],
                authority_unchanged=not unsigned,
                explicit_unsigned_configuration=unsigned,
                key_files_unchanged=True,
                old_process_replaced=True,
                full_node_observation=recovered["expired_full_node"],
            )
            self.save()
            return
        self.alive()
        self.receipt.update(
            phase="recovered_with_peer_still_expired",
            last_checkpoint=recovered["last_checkpoint"],
            same_expired_process=True,
            authority_unchanged=True,
        )
        self.save()
