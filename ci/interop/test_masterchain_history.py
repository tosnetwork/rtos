"""Collector admission controls; native proof/BOC controls run separately."""

import asyncio
import base64
import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import masterchain_history as history


def block(n):
    return {
        "workchain": -1,
        "shard": str(-(1 << 63)),
        "seqno": n,
        "root_hash": f"root-{n}",
        "file_hash": f"file-{n}",
    }


def member(i):
    return base64.b64encode(
        hashlib.sha256(f"n6-validator-id-{i}".encode()).digest()
    ).decode()


def live_root(n=3, count=4):
    return {
        "block": block(n),
        "previous_block": block(n - 1),
        "file_hash_checked": True,
        "cell_hash_checked": True,
        "header_identity_checked": True,
        "state_update_matches_both": True,
        "configuration": {
            "current": {
                "members": [
                    {"validator_id": member(i), "weight": 17} for i in range(count)
                ]
            }
        },
        "verified_final_certificates": [
            {
                "final_certificate_checked": True,
                "validator_ids": [member(i) for i in range(count)],
                "verified_weight": count * 17,
            }
        ],
    }


class MasterchainHistoryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.directory = self.root / "checkpoint"
        self.directory.mkdir()
        self.cache = {}
        self.body = AsyncMock(
            side_effect=lambda snapshot, node, target, directory: {
                "id": target,
                "boc": "body",
            }
        )
        self.states = AsyncMock(
            side_effect=lambda snapshot, config, name, target, directory: {
                "id": target,
                "name": name,
            }
        )
        self.cert = AsyncMock(
            return_value={"kind": "cpp", "proof": "native-verification-required"}
        )
        self.check = AsyncMock(side_effect=self.native)
        for name, mock in [
            ("cpp_block", self.body),
            ("native_state", self.states),
            ("cpp_certificate", self.cert),
            ("child_checked", self.check),
        ]:
            p = patch.object(history, name, mock)
            p.start()
            self.addCleanup(p.stop)

    async def native(self, command, log):
        request = json.loads(Path(command[1]).read_text())
        n = request["block"]["id"]["seqno"]
        if request["mode"] == "masterchain-header":
            result = {
                "mode": "masterchain-header",
                "block": block(n),
                "previous_block": block(n - 1),
                "created_by": member(1) if n == 1 else member(0),
                "state_root_hash": f"state-{n}",
                "finality_checked": False,
                "states_checked": False,
                "rpc_heads_checked": False,
            }
        elif request["mode"] == "state-copies":
            result = {
                "mode": "state-copies",
                "block": block(n),
                "state_root_hash": f"state-{n}",
                "sources": [s["name"] for s in request["states"]],
                "finality_checked": False,
            }
        else:
            count = request["fixture_validator_count"]
            result = {
                "mode": "finality-witness",
                "block": block(n),
                "previous_block": block(n - 1),
                "created_by": member(1) if n == 1 else member(0),
                "state_root_hash": f"state-{n}",
                "rpc_heads_checked": False,
                "state_update_matches_full_state": True,
                "configuration": {
                    "current": {
                        "members": [
                            {"validator_id": member(i), "weight": 17}
                            for i in range(count)
                        ]
                    }
                },
                "verified_final_certificates": [
                    {
                        "final_certificate_checked": True,
                        "validator_ids": [member(i) for i in range(count)],
                        "verified_weight": count * 17,
                    }
                ],
            }
        Path(command[2]).write_text(json.dumps(result))

    async def collect(self, count=4, **options):
        values = {
            "args": SimpleNamespace(snapshot="snapshot", block_checker="checker"),
            "nodes": ["cpp"],
            "lite_configs": list(range(count)),
            "endpoint_names": [f"peer-{i}" for i in range(count)],
            "sample": {
                "zerostate": block(0),
                "governing_zerostate_boc": "genesis",
                "fixture_validator_count": count,
                "reference": {"last": block(3)},
                "comparison": {"last": block(3)},
                "rust": {"last": block(3)},
            },
            "checked": live_root(3, count),
            "directory": self.directory,
            "deadline": time.monotonic() + 5,
            "missing": {member(1)},
            "expected_weights": {i: 17 for i in range(count)},
            "cache": self.cache,
        }
        values.update(options)
        return await history.collect_masterchain_history(**values)

    async def test_every_endpoint_state_and_finality_without_synthetic_heads(self):
        for count in [3, 4, 6]:
            with self.subTest(count=count):
                directory = self.root / str(count)
                directory.mkdir()
                self.states.reset_mock()
                result = await self.collect(count, directory=directory, cache={})
                self.assertEqual(result[0][0]["block"], block(1))
                self.assertEqual(self.states.await_count, count)
                request = json.loads((result[0][1] / "sample.json").read_text())
                self.assertEqual(request["mode"], "finality-witness")
                for key in ["reference", "comparison", "rust", "references"]:
                    self.assertNotIn(key, request)
                self.assertEqual(
                    set(result[0][2]["sources"]), {f"peer-{i}" for i in range(count)}
                )

    async def test_cache_retains_original_proof_and_path(self):
        first = await self.collect()
        for mock in [self.body, self.states, self.cert, self.check]:
            mock.reset_mock()
        other = self.root / "later"
        other.mkdir()
        self.assertEqual(await self.collect(directory=other), first)
        for mock in [self.body, self.states, self.cert, self.check]:
            mock.assert_not_awaited()

    async def test_cache_cannot_skip_state_admission(self):
        await self.collect()
        next(v for v in self.cache.values() if v[3] is not None)[3]["sources"][-1] = (
            "foreign"
        )
        other = self.root / "changed-cache"
        other.mkdir()
        self.body.reset_mock()
        with self.assertRaisesRegex(RuntimeError, "exact checkpoint"):
            await self.collect(directory=other)
        self.body.assert_not_awaited()

    async def test_search_keeps_the_64_parent_bound(self):
        result = await self.collect(checked=live_root(1001))
        self.assertEqual(result, [])
        self.assertEqual(self.body.await_count, 64)
        self.assertEqual(self.states.await_count, 0)

    async def test_no_missing_creator_does_no_io(self):
        self.assertEqual(await self.collect(missing=set()), [])
        self.body.assert_not_awaited()

    async def test_cached_header_needs_full_upgrade_before_creator_admission(self):
        await self.collect()
        self.body.reset_mock()
        self.states.reset_mock()
        result = await self.collect(missing={member(0)})
        self.assertEqual(result[0][0]["created_by"], member(0))
        self.assertEqual(set(result[0][2]["sources"]), {f"peer-{i}" for i in range(4)})
        self.assertEqual(self.states.await_count, 4)
        self.body.assert_not_awaited()

    async def test_unverified_descendant_cannot_authorize_header_traversal(self):
        for field in [
            "verified_final_certificates",
            "state_update_matches_both",
            "file_hash_checked",
            "cell_hash_checked",
            "header_identity_checked",
        ]:
            with self.subTest(field=field):
                checked = live_root()
                checked[field] = [] if field == "verified_final_certificates" else False
                with self.assertRaisesRegex(RuntimeError, "authenticated live Final"):
                    await self.collect(checked=checked)
        self.body.assert_not_awaited()

    async def test_expired_deadline_starts_no_read(self):
        with self.assertRaises(TimeoutError):
            await self.collect(deadline=time.monotonic() - 1)
        self.body.assert_not_awaited()

    async def test_timeout_cancels_owned_export(self):
        closed = []

        async def slow(*args):
            try:
                await asyncio.Event().wait()
            finally:
                closed.append(True)

        self.body.side_effect = slow
        with self.assertRaises(TimeoutError):
            await self.collect(deadline=time.monotonic() + 0.02)
        self.assertEqual(closed, [True])
        self.states.assert_not_awaited()

    async def test_genesis_and_old_checker_never_fetch_fake_parent(self):
        self.assertEqual(
            await self.collect(checked=live_root(1)),
            [],
        )
        old = live_root()
        del old["previous_block"]
        with self.assertRaisesRegex(RuntimeError, "ancestry-capable"):
            await self.collect(checked=old)
        self.body.assert_not_awaited()

    async def test_height_gap_is_refused_before_reads(self):
        wrong = live_root()
        wrong["previous_block"] = block(1)
        with self.assertRaisesRegex(RuntimeError, "exact predecessor"):
            await self.collect(checked=wrong)
        self.body.assert_not_awaited()

    async def test_native_rejection_never_populates_cache(self):
        self.check.side_effect = RuntimeError("native rejected")
        with self.assertRaisesRegex(RuntimeError, "native rejected"):
            await self.collect()
        self.assertFalse(self.cache)

    async def test_each_native_admission_field_is_required_before_caching(self):
        for field in [
            "target",
            "head",
            "state",
            "committee",
            "cert",
            "weight",
            "sources",
            "copy-root",
        ]:
            with self.subTest(field=field):
                directory = self.root / field
                directory.mkdir()

                async def alter(command, log, field=field):
                    await self.native(command, log)
                    p = Path(command[2])
                    r = json.loads(p.read_text())
                    if r["mode"] == "finality-witness":
                        if field == "target":
                            r["block"] = block(999)
                        if field == "head":
                            r["rpc_heads_checked"] = True
                        if field == "state":
                            r["state_update_matches_full_state"] = False
                        if field == "committee":
                            r["configuration"]["current"]["members"].pop()
                        if field == "cert":
                            r["verified_final_certificates"][0][
                                "final_certificate_checked"
                            ] = False
                        if field == "weight":
                            r["verified_final_certificates"][0]["verified_weight"] = 1
                    elif r["mode"] == "state-copies":
                        if field == "sources":
                            r["sources"][-1] = "foreign"
                        if field == "copy-root":
                            r["state_root_hash"] = "foreign"
                    p.write_text(json.dumps(r))

                self.check.side_effect = alter
                with self.assertRaisesRegex(RuntimeError, "exact checkpoint"):
                    await self.collect(directory=directory, cache={})

    async def test_record_requires_rust_local_collation_at_exact_height(self):
        checked, directory, copies = (await self.collect())[0]
        creators = {}
        node = self.root / "rust"
        node.mkdir()
        (node / "node.log").write_text(
            "(-1:8000000000000000, 2): Collation successful\n"
        )
        args = (
            (checked, directory, copies),
            block(3),
            {member(1): ("rust", 1)},
            [{"index": 1, "directory": node}],
            creators,
            self.root,
        )
        with self.assertRaisesRegex(RuntimeError, "local collation"):
            history.record_masterchain_history(*args)
        self.assertFalse(creators)
        (node / "node.log").write_text(
            "(-1:8000000000000000, 1): ValidatorGroup::on_generate_slot: Collation successful\n"
        )
        history.record_masterchain_history(*args)
        self.assertTrue(creators[member(1)]["historical"])
        self.assertFalse(creators[member(1)]["block_check"]["rpc_heads_checked"])
