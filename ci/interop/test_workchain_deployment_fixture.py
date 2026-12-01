"""Control-flow counterexamples; real membership/Final checks run in the native/mixed fixture."""

import base64
import copy
import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from workchain_deployment_fixture import (
    WorkchainDeployment,
    require_deployment_membership,
)


def bid():
    return {
        "workchain": 0,
        "shard": str(-(1 << 63)),
        "seqno": 15,
        "root_hash": base64.b64encode(b"r" * 32).decode(),
        "file_hash": base64.b64encode(b"f" * 32).decode(),
    }


def inputs():
    receipt = {
        "block": bid(),
        "required_transaction": {"account": "a", "lt": 17, "hash": "h"},
    }
    names = ["cpp-0", "cpp-1", "rust-2", "rust-3"]
    checked = {
        "verified_final_certificates": [{"final_certificate_checked": True}],
        "workchain_check": {
            "block": bid(),
            "created_by": "cpp",
            "transaction": {
                **receipt["required_transaction"],
                "block_membership_checked": True,
            },
            "masterchain_anchor_checked": True,
            "block_file_cell_and_header_checked": True,
            "all_declared_states_match_block_update": True,
            "fixture_validator_count": 4,
            "states": [{"name": name} for name in names],
        },
    }
    return receipt, names, checked


class EvidenceTests(unittest.TestCase):
    def test_broadcast_or_matching_height_is_not_membership(self):
        receipt, names, checked = inputs()
        require_deployment_membership(checked, receipt, names)
        changes = [
            lambda x: x["workchain_check"].pop("transaction"),
            lambda x: x["workchain_check"]["block"].update(root_hash="other"),
            lambda x: x["workchain_check"]["transaction"].update(hash="other"),
            lambda x: x["workchain_check"]["transaction"].update(lt=18),
            lambda x: x["workchain_check"]["states"].pop(),
            lambda x: x.update(verified_final_certificates=[]),
            lambda x: x["workchain_check"].update(
                all_declared_states_match_block_update=False
            ),
        ]
        for change in changes:
            wrong = copy.deepcopy(checked)
            change(wrong)
            with self.assertRaises((RuntimeError, KeyError, ValueError)):
                require_deployment_membership(wrong, receipt, names)

    def test_execution_log_requires_full_identity_or_authenticated_creator(self):
        receipt, names, checked = inputs()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            node = root / "rust-2"
            node.mkdir()
            workload = WorkchainDeployment(
                None, root, None, None, [], names, [{"index": 2, "directory": node}]
            )
            workload.receipt = receipt
            workload.evidence = (checked, root)
            prefix = "ASYNC VALIDATED (0:8000000000000000, 15, rh " + (b"r" * 32).hex()
            (node / "node.log").write_text(prefix + ", fh " + (b"x" * 32).hex() + ")\n")
            self.assertIsNone(workload.execution_logs())
            (node / "node.log").write_text(prefix + ", fh " + (b"f" * 32).hex() + ")\n")
            self.assertEqual(
                workload.execution_logs()["2"]["kind"], "exact_candidate_validation"
            )
            (node / "node.log").write_text(
                "(0:8000000000000000, 15): ValidatorGroup::on_generate_slot: x Collation successful\n"
            )
            self.assertIsNone(workload.execution_logs())
            checked["workchain_check"]["created_by"] = base64.b64encode(
                hashlib.sha256(b"n6-validator-id-2").digest()
            ).decode()
            self.assertEqual(
                workload.execution_logs()["2"]["kind"],
                "authenticated_creator_collation",
            )


class TimingTests(unittest.IsolatedAsyncioTestCase):
    async def test_late_receipt_reuses_an_already_checked_checkpoint(self):
        receipt, names, checked = inputs()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workload = WorkchainDeployment(
                SimpleNamespace(), root, None, None, [], names, []
            )

            async def capture(*_):
                workload.evidence = (checked, root)

            workload.capture = AsyncMock(side_effect=capture)
            deadline = time.monotonic() + 5
            await workload.observe({}, checked, root, deadline)
            workload.capture.assert_not_called()
            workload.receipt = receipt
            await workload.poll(deadline)
            workload.capture.assert_awaited_once()
            self.assertEqual(workload.verified["checked_transaction"]["hash"], "h")


class AuthenticatedTopTests(unittest.IsolatedAsyncioTestCase):
    async def test_mc_anchor_starts_full_wc_proof_without_general_wc_checkpoint(self):
        receipt, names, result = inputs()
        checked = {"shard_tops": [receipt["block"]]}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = SimpleNamespace(snapshot=root, block_checker="checker")
            node = SimpleNamespace(toslib_client=AsyncMock())
            workload = WorkchainDeployment(args, root, None, node, names, names, [])
            workload.receipt = receipt

            async def run_checker(command, _log):
                request = json.loads(Path(command[1]).read_text())
                self.assertEqual(
                    request["workchain"]["required_transaction"],
                    receipt["required_transaction"],
                )
                self.assertEqual(len(request["workchain"]["states"]), 4)
                Path(command[2]).write_text(json.dumps(result))

            body = {"id": receipt["block"], "boc": "native-body"}
            with (
                patch(
                    "workchain_deployment_fixture.cpp_block",
                    new=AsyncMock(return_value=body),
                ) as block,
                patch(
                    "workchain_deployment_fixture.native_state",
                    new=AsyncMock(return_value={"boc": "native-state"}),
                ) as state,
                patch(
                    "workchain_deployment_fixture.child_checked",
                    new=AsyncMock(side_effect=run_checker),
                ),
            ):
                await workload.capture({}, checked, time.monotonic() + 5)
                block.assert_awaited_once()
                self.assertEqual(state.await_count, 4)
                self.assertIsNotNone(workload.evidence)


if __name__ == "__main__":
    unittest.main()
