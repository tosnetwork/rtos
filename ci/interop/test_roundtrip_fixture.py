"""Counterexamples for the joint proof gate and bounded execution-log reader."""

import asyncio
import base64
import copy
import hashlib
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from roundtrip_fixture import (
    NativeStateNotReady,
    RoundtripDeployment,
    check_roundtrip_result,
    read_account_state,
    require_roundtrip_membership,
)
from test_workchain_deployment_fixture import inputs as wc_inputs


def inputs(cpp=2):
    source, _names, checked = wc_inputs()
    source["address"] = "0:source"
    funding = copy.deepcopy(source)
    funding["required_transaction"]["lt"] -= 1
    destination = copy.deepcopy(source)
    destination["address"] = "-1:target"
    destination["block"].update(workchain=-1, seqno=20)
    destination["required_transaction"] = {"account": "m", "lt": 25, "hash": "mh"}
    receipts = {"funding": funding, "source": source, "destination": destination}
    names = [f"cpp-{i}" if i < cpp else f"rust-{i}" for i in range(4)]
    checked["workchain_check"]["states"] = [{"name": name} for name in names]
    checked.update(
        status="block_and_state_match",
        block=destination["block"],
        created_by="cpp",
        mode="finality-witness",
        rpc_heads_checked=False,
        state_update_matches_full_state=True,
        file_hash_checked=True,
        cell_hash_checked=True,
        header_identity_checked=True,
        state_root_hash="state",
        transaction=dict(
            destination["required_transaction"], block_membership_checked=True
        ),
        masterchain_states_check={
            "mode": "state-copies",
            "block": destination["block"],
            "sources": names.copy(),
            "state_root_hash": "state",
            "finality_checked": False,
            "fixture_validator_count": 4,
            "all_declared_states_match_block_update": True,
        },
        transaction_link={
            "same_message_checked": True,
            "amount_nanotos": 100_000_000,
            "message_hash": base64.b64encode(b"m" * 32).decode(),
            "source_transaction": source["required_transaction"],
            "destination_transaction": destination["required_transaction"],
        },
    )
    return receipts, names, checked


def funding_proof(receipts, cpp=2):
    return {
        "status": "funded_transaction_in_authenticated_workchain",
        "amount_nanotos": 1_000_000_000,
        "receipt": copy.deepcopy(receipts["funding"]),
        "checked_transaction": dict(
            receipts["funding"]["required_transaction"], block_membership_checked=True
        ),
        "rust_execution": {
            str(i): {"kind": "exact_candidate_validation", "line": "funded"}
            for i in range(cpp, 4)
        },
    }


class RoundtripTests(unittest.TestCase):
    def test_joint_gate_requires_both_transactions_all_states_and_final(self):
        receipts, names, checked = inputs()
        require_roundtrip_membership(checked, receipts, names)
        defects = [
            lambda c: c["transaction"].update(hash="wrong"),
            lambda c: c["block"].update(seqno=999),
            lambda c: c["masterchain_states_check"]["sources"].pop(),
            lambda c: c["masterchain_states_check"].update(finality_checked=True),
            lambda c: c.update(rpc_heads_checked=True),
            lambda c: c.update(verified_final_certificates=[]),
            lambda c: c["transaction_link"].update(same_message_checked=False),
            lambda c: c["transaction_link"].update(amount_nanotos=100_000_001),
            lambda c: c["transaction_link"].update(message_hash=""),
            lambda c: c["workchain_check"]["transaction"].update(hash="wrong"),
        ]
        for mutate in defects:
            bad = copy.deepcopy(checked)
            mutate(bad)
            with self.assertRaises((RuntimeError, ValueError)):
                require_roundtrip_membership(bad, receipts, names)

    def test_result_requires_every_rust_member_in_both_chains(self):
        for cpp in [2, 4]:
            receipts, _names, checked = inputs(cpp)
            result = {
                "status": "funded_roundtrip_in_authenticated_blocks",
                "funding_amount_nanotos": 1_000_000_000,
                "return_amount_nanotos": 100_000_000,
                "receipts": receipts,
                "funding_proof": funding_proof(receipts, cpp),
                "checked": checked,
                "rust_execution": {
                    str(i): {
                        k: {"kind": "exact_candidate_validation", "line": "exact"}
                        for k in ["mc", "wc"]
                    }
                    for i in range(cpp, 4)
                },
            }
            check_roundtrip_result(result, cpp)
            missing = copy.deepcopy(result)
            missing.pop("funding_proof")
            with self.assertRaises(ValueError):
                check_roundtrip_result(missing, cpp)
            wrong = copy.deepcopy(result)
            wrong["funding_proof"]["receipt"]["required_transaction"]["lt"] -= 1
            wrong["funding_proof"]["checked_transaction"]["lt"] -= 1
            with self.assertRaisesRegex(ValueError, "differs from its receipt"):
                check_roundtrip_result(wrong, cpp)
            if cpp == 2:
                result["rust_execution"]["2"].pop("mc")
                with self.assertRaises(ValueError):
                    check_roundtrip_result(result, cpp)

    def test_log_identity_and_authenticated_producer_are_required(self):
        receipts, _names, checked = inputs()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            obj = RoundtripDeployment.__new__(RoundtripDeployment)
            obj.receipts = receipts
            obj.evidence = checked, root
            obj.rust_nodes = [{"index": 2, "directory": root}]

            def line(block):
                rh = base64.b64decode(block["root_hash"]).hex()
                fh = base64.b64decode(block["file_hash"]).hex()
                return f"ASYNC VALIDATED ({block['workchain']}:8000000000000000, {block['seqno']}, rh {rh}, fh {fh})"

            mc, wc = (
                line(receipts["destination"]["block"]),
                line(receipts["source"]["block"]),
            )
            log = root / "node.log"
            log.write_text(
                wc + "\n" + mc.replace("fh " + "66" * 32, "fh " + "00" * 32) + "\n"
            )
            self.assertIsNone(obj.execution_logs())
            log.write_text(wc + "\n" + mc + "\n")
            self.assertEqual(
                obj.execution_logs()["2"]["mc"]["kind"], "exact_candidate_validation"
            )
            log.write_text(
                wc
                + "\n(-1:8000000000000000, 20): ValidatorGroup::on_generate_slot: ready Collation successful\n"
            )
            self.assertIsNone(obj.execution_logs())
            checked["created_by"] = base64.b64encode(
                hashlib.sha256(b"n6-validator-id-2").digest()
            ).decode()
            self.assertEqual(
                obj.execution_logs()["2"]["mc"]["kind"],
                "authenticated_creator_collation",
            )
            log.write_bytes(b"x" * ((1 << 20) + 1))
            with self.assertRaisesRegex(RuntimeError, "fixture bound"):
                obj.execution_logs()


class LateReceiptTest(unittest.IsolatedAsyncioTestCase):
    async def test_cached_checkpoint_is_reused_after_receipts_arrive(self):
        receipts, names, checked = inputs(4)
        with tempfile.TemporaryDirectory() as directory:
            obj = RoundtripDeployment(None, Path(directory), None, None, [], names, [])
            deadline = time.monotonic() + 10
            await obj.observe({}, checked, Path(directory), deadline)

            async def capture(*_args):
                obj.evidence = checked, Path(directory)

            obj.capture = AsyncMock(side_effect=capture)
            obj.receipts = receipts
            await obj.poll(deadline)
            obj.capture.assert_not_awaited()
            self.assertFalse(obj.funding_ready.is_set())
            obj.funding.verified = funding_proof(receipts, 4)
            await obj.poll(deadline)
            self.assertTrue(obj.funding_ready.is_set())
            obj.capture.assert_awaited_once()
            self.assertIsNotNone(obj.verified)


class HistoricalCaptureTests(unittest.IsolatedAsyncioTestCase):
    async def test_fetches_target_states_before_common_rpc_head(self):
        receipts, names, checked = inputs(4)
        checked["block"] = {"seqno": receipts["destination"]["block"]["seqno"] - 1}
        with tempfile.TemporaryDirectory() as directory:
            obj = RoundtripDeployment(
                SimpleNamespace(snapshot=Path(directory)),
                Path(directory),
                None,
                None,
                names,
                names,
                [],
            )
            obj.receipts = receipts
            with patch(
                "roundtrip_fixture.native_state",
                new=AsyncMock(side_effect=NativeStateNotReady("target unavailable")),
            ) as state:
                obj.funding.verified = funding_proof(receipts, 4)
                await obj.observe({}, checked, Path(directory), time.monotonic() + 10)
                self.assertEqual(state.await_count, 8)
                self.assertIsNone(obj.evidence)


class AccountReadinessTests(unittest.IsolatedAsyncioTestCase):
    async def test_readiness_retry_never_calls_sender(self):
        class NotReady(Exception):
            code = 500

        client = type("Client", (), {})()
        client.raw_get_account_state = AsyncMock(
            side_effect=[
                NotReady("LITE_SERVER_NOTREADY: cannot load block"),
                {"balance": 1},
            ]
        )
        client.send = AsyncMock()
        self.assertEqual(
            await read_account_state(client, "target", time.monotonic() + 2),
            {"balance": 1},
        )
        self.assertEqual(client.raw_get_account_state.await_count, 2)
        client.send.assert_not_awaited()

    async def test_unknown_error_is_not_retried_and_readiness_has_deadline(self):
        class ServerError(Exception):
            code = 500

        client = type("Client", (), {})()
        fatal = ServerError("invalid proof")
        client.raw_get_account_state = AsyncMock(side_effect=fatal)
        with self.assertRaisesRegex(ServerError, "invalid proof"):
            await read_account_state(client, "target", time.monotonic() + 1)
        client.raw_get_account_state.assert_awaited_once()
        client.raw_get_account_state = AsyncMock(
            side_effect=ServerError("LITE_SERVER_NOTREADY: cannot load block")
        )
        with self.assertRaises(TimeoutError):
            await read_account_state(
                client, "target", asyncio.get_running_loop().time() + 0.01
            )
        client.raw_get_account_state.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
