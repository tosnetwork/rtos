"""Tests for retaining RPC heads independently of proof collection."""

import asyncio
import time
import unittest
from unittest.mock import patch

import rotation_fixture as rotation


def block(seqno):
    return {
        "workchain": -1,
        "shard": str(-(1 << 63)),
        "seqno": seqno,
        "root_hash": f"root-{seqno}",
        "file_hash": f"file-{seqno}",
    }


class RotationHeadSamplingTests(unittest.IsolatedAsyncioTestCase):
    async def test_keeps_intermediate_heads_when_consumer_is_busy(self):
        zero = block(0)
        latest = [None]
        history = {}
        observed_two = asyncio.Event()
        await_first = asyncio.Event()
        calls = 0

        async def response(*_args):
            nonlocal calls
            calls += 1
            if calls == 1:
                await_first.set()
                return {"init": zero, "last": block(1)}
            if calls == 2:
                raise OSError("transient RPC failure")
            observed_two.set()
            return {"init": zero, "last": block(2)}

        with patch.object(rotation.asyncio, "to_thread", response):
            task = asyncio.create_task(
                rotation.sample_rotation_heads(
                    "http://local", zero, history, latest, 0, time.monotonic() + 2
                )
            )
            try:
                await asyncio.wait_for(await_first.wait(), 1)
                await asyncio.wait_for(observed_two.wait(), 1)
                self.assertEqual(latest, [2])
                self.assertEqual(
                    set(history), {rotation.identity(block(i)) for i in (1, 2)}
                )
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_wrong_genesis_is_not_a_transient_error(self):
        async def response(*_args):
            return {"init": block(5), "last": block(1)}

        with (
            patch.object(rotation.asyncio, "to_thread", response),
            self.assertRaisesRegex(RuntimeError, "moved to another Genesis"),
        ):
            await rotation.sample_rotation_heads(
                "http://local", block(0), {}, [None], 0, time.monotonic() + 1
            )
