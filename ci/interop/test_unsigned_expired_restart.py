"""Integrated unsigned expired-member restart: arguments, provenance and receipts."""

import asyncio
import copy
import hashlib
import json
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from scenario_execution import check_result, make_profile
from scenario_expiry import (
    check_unsigned_recovery_components,
    check_unsigned_recovery_evidence,
    cleanup_artifacts,
    expiry_arguments,
)
from scenario_matrix import member_id
from test_scenario_execution import rotation_result
from test_scenario_restart import fixture

SESSION = "ab" * 32
INTENT = (
    f"consensus.0.8000000000000000.1.{SESSION}.validator/finality-intents/"
    f"14-{'cd' * 32}.json"
)


def components():
    partition, recovery = fixture(member=5)
    recovery.update(
        vote=None,
        leaders={},
        expired_full_node={"signing_authority_restored": False},
        original_obligations_authenticated_and_cleaned=True,
        pre_restart_pending_intent_count=1,
        sealed_frontier_stop={
            "attempts": 1,
            "elapsed_seconds": 0.03,
            "limit_seconds": 10,
            "pending_intents": [INTENT],
            "all_pending_intents_sealed": True,
        },
        unsigned_configuration={
            "mode": "explicit_unsigned_original_database",
            "before_sha256": "1" * 64,
            "after_sha256": "2" * 64,
            "hash_encoding": "original_file_bytes",
            "removed_fields": ["pq_consensus", "validator_keys"],
            "all_other_fields_unchanged": True,
            "signing_configuration_removed": True,
            "original_config_unchanged": False,
        },
    )
    partition["budget_started_at_unix"] = 50.0
    expiry = {"budget_started_at_unix": 50.0, "cleanup_capture_before_expiry": True}
    return partition, recovery, expiry


def write_evidence(runtime, recovery, *, approval=True):
    outputs = [{"block_id": "b", "is_final": True, "source_validator": "aa"}]
    if approval:
        outputs.insert(0, {"block_id": "a", "is_final": False, "source_validator": "aa"})
    directory = runtime / "recovery"
    (directory / "original-intents").mkdir(parents=True)
    (directory / "original-accepted/0").mkdir(parents=True)
    (directory / "original-intents/receipt.json").write_text(
        json.dumps(
            {
                "count": 1,
                "records": [
                    {
                        "path": INTENT,
                        "record": {"workchain": 0, "session_id": SESSION},
                        "sealed_outputs": {"record": {"outputs": outputs}},
                    }
                ],
            }
        )
    )
    (directory / "wc-input-selection.json").write_text(
        json.dumps(
            {
                "contains_approval": approval,
                "original_sets": 1,
                "original_pid": recovery["old_process"]["pid"],
            }
        )
    )
    proof = {
        "workchain_check": {
            "all_declared_states_match_block_update": True,
            "masterchain_anchor_checked": True,
            "block_file_cell_and_header_checked": True,
        }
    }
    (directory / "original-accepted/original-obligations-checked.json").write_text(
        json.dumps(
            {
                "original_sets_checked": 1,
                "outputs": [[copy.deepcopy(proof) for _ in outputs]],
                "original_pending_and_output_paths_absent": True,
                "unsigned_configuration_unchanged": True,
                "original_database_directory_unchanged": True,
            }
        )
    )
    (directory / "original-accepted/0/receipt.json").write_text(
        json.dumps(
            {
                "outputs_checked": len(outputs),
                "exact_final_trigger_and_complete_set_checked": True,
            }
        )
    )


class ArgumentTests(unittest.TestCase):
    def test_arguments_pass_the_direct_driver_preconditions(self):
        from rotation_fixture import reject_inactive_custody_faults
        from signer_expiry_fixture import expiry_plan

        with TemporaryDirectory() as tmp:
            library = Path(tmp) / "cleanup.so"
            library.write_bytes(b"library")
            args = expiry_arguments("expired-member-restart", "/packet.so", library)
            namespace = SimpleNamespace(
                unsigned_original_recovery=True,
                unsigned_workchain_originals=True,
                require_workchain_approval=True,
                intent_cleanup_library=library,
                expired_member_restart=True,
                partition_restart=True,
                signer_expiry_member=5,
                interrupt_rust_member=int(
                    args[args.index("--interrupt-rust-member") + 1]
                ),
                source_ack_fault=None,
                source_ack_partition_restart=False,
                recovery_below_quorum=False,
            )
            reject_inactive_custody_faults(namespace)
            template = {
                "schema": 1,
                "cpp_revision": "ref",
                "global_version": 17,
                "consensus": {},
                "auth_network_tag": "tag",
            }
            profile = make_profile("expired-member-restart", template, 1000)
            plan = expiry_plan(profile, namespace)
            self.assertEqual(plan["interrupted_member"], 5)
            self.assertEqual(plan["surviving_weight_during_interruption"], 51)
            namespace.intent_cleanup_library = Path(tmp) / "missing.so"
            with self.assertRaises(SystemExit):
                reject_inactive_custody_faults(namespace)

    def test_cleanup_library_provenance(self):
        from scenario_packet import file_hash

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "ci/interop"
            source.mkdir(parents=True)
            native = root / "rtos/src/tests/intent_cleanup_fault.c"
            native.parent.mkdir(parents=True)
            native.write_bytes(b"int x;\n")
            library = root / "cleanup.so"
            library.write_bytes(b"\x7fELF")
            record = root / "build.json"

            def build(**changes):
                value = {
                    "source": str(native),
                    "library": str(library),
                    "source_meta": {
                        "bytes": native.stat().st_size,
                        "sha256": file_hash(native),
                    },
                    "library_meta": {
                        "bytes": library.stat().st_size,
                        "sha256": file_hash(library),
                    },
                }
                value.update(changes)
                record.write_text(json.dumps(value))

            build()
            args = SimpleNamespace(
                intent_cleanup_library=library, intent_cleanup_build_record=record
            )
            self.assertEqual(
                cleanup_artifacts(args, source), [native, library, record]
            )
            library.write_bytes(b"\x7fELF changed")
            with self.assertRaisesRegex(ValueError, "differs from build receipt"):
                cleanup_artifacts(args, source)
            build(source=str(root / "other.c"))
            with self.assertRaisesRegex(ValueError, "different source"):
                cleanup_artifacts(args, source)
            with self.assertRaisesRegex(ValueError, "build record"):
                cleanup_artifacts(SimpleNamespace(intent_cleanup_library=library), source)


class ComponentTests(unittest.TestCase):
    def test_complete_receipts_pass_and_weakened_ones_fail(self):
        partition, recovery, expiry = components()
        check_unsigned_recovery_components(partition, recovery, expiry)
        result = rotation_result()
        result.update(partition_restart=partition, recovery=recovery, signer_expiry=expiry)
        check_result("expired-member-restart", result)
        for key, value in (
            ("source_ack_fault", {"phase": "recovered"}),
            ("source_ack_partition_restart", {"phase": "recovered"}),
        ):
            bad = copy.deepcopy(result)
            bad[key] = value
            with self.assertRaisesRegex(ValueError, "ACK custody"):
                check_result("expired-member-restart", bad)
        mutations = [
            lambda p, r, e: r.update(vote={"validator_id": member_id(5)}),
            lambda p, r, e: r.update(leaders={"masterchain": {}}),
            lambda p, r, e: r["expired_full_node"].update(
                signing_authority_restored=True
            ),
            lambda p, r, e: r.update(original_obligations_authenticated_and_cleaned=False),
            lambda p, r, e: r["unsigned_configuration"].update(
                signing_configuration_removed=False
            ),
            lambda p, r, e: r["unsigned_configuration"].update(
                removed_fields=["pq_consensus"]
            ),
            lambda p, r, e: r["sealed_frontier_stop"].update(
                all_pending_intents_sealed=False
            ),
            lambda p, r, e: r.update(pre_restart_pending_intent_count=2),
            lambda p, r, e: r["sealed_frontier_stop"].update(attempts=0),
            lambda p, r, e: e.update(budget_started_at_unix=51.0),
            lambda p, r, e: e.update(cleanup_capture_before_expiry=False),
            lambda p, r, e: p["survivor_certificates"][0].update(
                validator_ids=[member_id(i) for i in (0, 2, 5)]
            ),
        ]
        for mutate in mutations:
            p, r, e = copy.deepcopy((partition, recovery, expiry))
            mutate(p, r, e)
            with self.assertRaises((ValueError, TypeError)):
                check_unsigned_recovery_components(p, r, e)
        for key in ("unsigned_configuration", "sealed_frontier_stop"):
            p, r, e = copy.deepcopy((partition, recovery, expiry))
            del r[key]
            with self.assertRaises(TypeError):
                check_unsigned_recovery_components(p, r, e)


class EvidenceTests(unittest.TestCase):
    def test_retained_approval_and_native_proofs_are_required(self):
        _, recovery, _ = components()
        with TemporaryDirectory() as tmp:
            runtime = Path(tmp)
            write_evidence(runtime, recovery)
            check_unsigned_recovery_evidence(runtime, recovery)

            def mutate(relative, change):
                path = runtime / "recovery" / relative
                original = path.read_text()
                value = json.loads(original)
                change(value)
                path.write_text(json.dumps(value))
                try:
                    with self.assertRaises(ValueError):
                        check_unsigned_recovery_evidence(runtime, recovery)
                finally:
                    path.write_text(original)

            checked = "original-accepted/original-obligations-checked.json"
            for relative, change in (
                ("wc-input-selection.json", lambda v: v.update(contains_approval=False)),
                ("wc-input-selection.json", lambda v: v.update(original_pid=1)),
                ("original-intents/receipt.json", lambda v: v.update(count=2)),
                (
                    "original-intents/receipt.json",
                    lambda v: v["records"][0].update(path="other.json"),
                ),
                (
                    "original-intents/receipt.json",
                    lambda v: v["records"][0].update(sealed_outputs=None),
                ),
                (checked, lambda v: v["outputs"][0].pop()),
                (
                    checked,
                    lambda v: v["outputs"][0][0]["workchain_check"].update(
                        masterchain_anchor_checked=False
                    ),
                ),
                (checked, lambda v: v.update(original_pending_and_output_paths_absent=False)),
                ("original-accepted/0/receipt.json", lambda v: v.update(outputs_checked=1)),
            ):
                with self.subTest(relative=relative):
                    mutate(relative, change)
            check_unsigned_recovery_evidence(runtime, recovery)
        with TemporaryDirectory() as tmp:
            runtime = Path(tmp)
            write_evidence(runtime, recovery, approval=False)
            with self.assertRaisesRegex(ValueError, "Approval"):
                check_unsigned_recovery_evidence(runtime, recovery)


class UnsignedCustodyCopyTests(unittest.TestCase):
    def test_original_custody_bound_through_saved_pre_conversion_bytes(self):
        from scenario_expiry import check_expiry_authority_copies

        def sha(raw):
            return hashlib.sha256(raw).hexdigest()

        with TemporaryDirectory() as tmp:
            runtime = Path(tmp)
            node = runtime / "rust-5"
            evidence = runtime / "recovery/unsigned-configuration"
            directory = runtime / "signer-expiry"
            for path in (node, evidence, directory):
                path.mkdir(parents=True)
            custody = {"@type": "engine.validator.pqConsensus", "keys": [{}]}
            before = {"adnl": "transport", "pq_consensus": custody, "validator_keys": []}
            after = {"adnl": "transport"}
            before_raw = json.dumps(before).encode()
            after_raw = json.dumps(after).encode()
            (evidence / "config-before.json").write_bytes(before_raw)
            (evidence / "config-after.json").write_bytes(after_raw)
            (node / "config.json").write_bytes(after_raw)
            (node / "validator-prepared.json").write_text("prepared")
            loaded = "post-quantum consensus custody: loaded"
            (node / "node.log").write_text("start\n" + loaded + "\n")
            bindings = {
                str(node.resolve() / "config.json"): sha(before_raw),
                str(node.resolve() / "validator-prepared.json"): sha(b"prepared"),
            }
            (directory / "original-custody.json").write_text(json.dumps(custody))
            (directory / "original-validator-prepared.json").write_text("prepared")
            (directory / "original-profile.json").write_text(
                json.dumps(
                    {
                        "kind": "configured_pq_custody",
                        "loaded_line": loaded,
                        "authority_file_hashes": bindings,
                        "session": SESSION,
                    }
                )
            )
            (directory / "selected-runtime.json").write_text(
                json.dumps(
                    {"session": SESSION, "shard_workchain": -1, "role": "validator"}
                )
            )
            receipt = {
                "authority_kind": "configured_pq_custody",
                "authority_file_hashes": bindings,
                "custody_loaded_line": loaded,
                "session": SESSION,
            }
            recovery = {
                "unsigned_configuration": {
                    "before_sha256": sha(before_raw),
                    "after_sha256": sha(after_raw),
                    "removed_fields": ["pq_consensus", "validator_keys"],
                }
            }
            check_expiry_authority_copies(runtime, receipt, recovery)
            for path, raw, message in (
                (
                    node / "config.json",
                    json.dumps({"adnl": "other"}).encode(),
                    "conversion bytes",
                ),
                (
                    evidence / "config-after.json",
                    json.dumps({"adnl": "other"}).encode(),
                    "conversion bytes",
                ),
                (
                    directory / "original-custody.json",
                    b'{"renewed": true}',
                    "Saved custody",
                ),
                (node / "node.log", b"start\n", "public summary"),
            ):
                original = path.read_bytes()
                path.write_bytes(raw)
                with self.subTest(path=path.name), self.assertRaisesRegex(
                    ValueError, message
                ):
                    check_expiry_authority_copies(runtime, receipt, recovery)
                path.write_bytes(original)
            # A conversion that also drops a transport field is refused.
            changed = {"other": 1}
            changed_raw = json.dumps(changed).encode()
            for path in (evidence / "config-after.json", node / "config.json"):
                path.write_bytes(changed_raw)
            bad = copy.deepcopy(recovery)
            bad["unsigned_configuration"]["after_sha256"] = sha(changed_raw)
            with self.assertRaisesRegex(ValueError, "more than the signing fields"):
                check_expiry_authority_copies(runtime, receipt, bad)
            with self.assertRaisesRegex(ValueError, "configured custody"):
                check_expiry_authority_copies(
                    runtime, dict(receipt, authority_kind="isolated"), recovery
                )


@unittest.skipUnless(sys.platform == "linux", "Linux process group-stop")
class SealedFrontierStopTests(unittest.TestCase):
    def namespace(self, root):
        intents = root / f"consensus.0.1.{SESSION}.validator/finality-intents"
        (intents / "outputs-v1").mkdir(parents=True)
        intent = intents / f"14-{'cd' * 32}.json"
        intent.write_text("{}")
        return intents, intent

    def run_child(self):
        return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])

    def test_waits_for_sealed_outputs_and_leaves_process_stopped(self):
        from expired_member_restart_fixture import (
            stop_at_sealed_frontier,
            thread_group_stopped,
        )

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            intents, intent = self.namespace(root)
            child = self.run_child()
            try:

                def seal():
                    time.sleep(0.3)
                    (intents / "outputs-v1" / (intent.stem + ".outputs")).write_text("{}")

                worker = threading.Thread(target=seal)
                worker.start()
                receipt = asyncio.run(
                    stop_at_sealed_frontier(child, root, time.monotonic() + 30)
                )
                worker.join()
                self.assertTrue(receipt["all_pending_intents_sealed"])
                self.assertGreater(receipt["attempts"], 1)
                self.assertEqual(
                    receipt["pending_intents"], [str(intent.relative_to(root))]
                )
                self.assertTrue(thread_group_stopped(child.pid))
            finally:
                child.kill()
                child.wait()

    def test_unsealed_frontier_times_out_and_resumes_the_process(self):
        from expired_member_restart_fixture import (
            stop_at_sealed_frontier,
            thread_group_stopped,
        )

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.namespace(root)
            child = self.run_child()
            try:
                with self.assertRaisesRegex(TimeoutError, "unsealed"):
                    asyncio.run(
                        stop_at_sealed_frontier(
                            child, root, time.monotonic() + 30, limit=0.3
                        )
                    )
                time.sleep(0.05)
                self.assertFalse(thread_group_stopped(child.pid))
                self.assertIsNone(child.poll())
            finally:
                child.kill()
                child.wait()

    def test_empty_frontier_is_not_a_stop_point(self):
        from expired_member_restart_fixture import stop_at_sealed_frontier

        with TemporaryDirectory() as tmp:
            child = self.run_child()
            try:
                with self.assertRaises(TimeoutError):
                    asyncio.run(
                        stop_at_sealed_frontier(
                            child, Path(tmp), time.monotonic() + 30, limit=0.2
                        )
                    )
            finally:
                child.kill()
                child.wait()


if __name__ == "__main__":
    unittest.main()
