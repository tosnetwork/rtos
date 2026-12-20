# Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests of ops/signing_fence.py. Run: python3 -m unittest discover -s ops"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import signing_fence as sf

VALIDATOR = "ab" * 32


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = sf.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class FenceTool(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.configs = Path(self._tmp.name)
        (self.configs / sf.ANCHOR_DIR).mkdir(mode=0o700)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def fence(self) -> dict:
        return json.loads(sf.fence_path(self.configs).read_text())

    def test_write_adds_the_margin_and_never_lowers(self) -> None:
        code, _, err = run(
            "write", "--configs", str(self.configs), "--validator", VALIDATOR,
            "--observed", "-1:8000000000000000:41", "--observed", "0:8000000000000000:12",
        )
        self.assertEqual(code, 0, err)
        fence = self.fence()
        self.assertEqual(
            fence["shards"],
            [
                {"workchain": -1, "shard": "8000000000000000", "catchain_seqno": 43},
                {"workchain": 0, "shard": "8000000000000000", "catchain_seqno": 14},
            ],
        )
        self.assertEqual(sf.fence_path(self.configs).stat().st_mode & 0o777, 0o600)
        code, _, err = run(
            "write", "--configs", str(self.configs), "--validator", VALIDATOR,
            "--observed", "-1:8000000000000000:10",
        )
        self.assertEqual(code, 2)
        self.assertIn("refusing to lower", err)
        self.assertEqual(self.fence()["shards"][0]["catchain_seqno"], 43)
        code, _, err = run(
            "write", "--configs", str(self.configs), "--validator", "cd" * 32,
            "--observed", "-1:8000000000000000:50",
        )
        self.assertEqual(code, 2)
        self.assertIn("another validator", err)

    def test_stop_keeps_shards_and_resume_lifts_only_the_stop(self) -> None:
        run("write", "--configs", str(self.configs), "--validator", VALIDATOR,
            "--observed", "-1:8000000000000000:5")
        code, _, _ = run("stop", "--configs", str(self.configs), "--validator", VALIDATOR)
        self.assertEqual(code, 0)
        self.assertTrue(self.fence()["stop"])
        self.assertEqual(len(self.fence()["shards"]), 1)
        self.assertEqual(run("resume", "--configs", str(self.configs))[0], 0)
        self.assertFalse(self.fence()["stop"])
        self.assertEqual(self.fence()["shards"][0]["catchain_seqno"], 7)
        self.assertEqual(run("resume", "--configs", str(self.configs))[0], 2)

    def test_a_bare_stop_is_removed_by_resume(self) -> None:
        run("stop", "--configs", str(self.configs), "--validator", VALIDATOR)
        self.assertEqual(self.fence()["shards"], [])
        self.assertEqual(run("resume", "--configs", str(self.configs))[0], 0)
        self.assertFalse(sf.fence_path(self.configs).exists())

    def test_malformed_input_and_files_are_refused(self) -> None:
        for observed in ["-1:8000:5", "-1:800000000000000g:5", "x:8000000000000000:5",
                         "-1:0000000000000000:5", "-1:8000000000000000:-1",
                         "-1:8000000000000000:4294967295", "-1:8000000000000000"]:
            code, _, _ = run("write", "--configs", str(self.configs), "--validator", VALIDATOR,
                             "--observed", observed)
            self.assertEqual(code, 2, observed)
        self.assertEqual(run("write", "--configs", str(self.configs), "--validator", "zz",
                             "--observed", "-1:8000000000000000:1")[0], 2)
        for content in ["{", json.dumps({"schema": 1}),
                        json.dumps({"schema": 2, "validator": VALIDATOR, "stop": True, "shards": []}),
                        json.dumps({"schema": 1, "validator": VALIDATOR, "stop": False, "shards": []})]:
            sf.fence_path(self.configs).write_text(content)
            self.assertEqual(run("show", "--configs", str(self.configs))[0], 2, content)

    def test_writing_needs_the_anchor_directory(self) -> None:
        other = Path(self._tmp.name) / "fresh"
        other.mkdir()
        code, _, err = run("stop", "--configs", str(other), "--validator", VALIDATOR)
        self.assertEqual(code, 2)
        self.assertIn("--check-config", err)

    def test_prove_stopped(self) -> None:
        anchor = self.configs / sf.ANCHOR_DIR / ("11" * 32 + ".anchor")
        anchor.write_text(json.dumps({"binding": "11" * 32, "epoch": 3, "token": "00" * 16,
                                      "sequence": 9}))
        report = sf.prove_stopped(self.configs, 0.2)
        self.assertFalse(report["node_running"])
        self.assertTrue(report["verdict"].startswith("stopped"))
        lock = self.configs / sf.CONFIG_LOCK
        lock.write_bytes(b"")
        holder = subprocess.Popen(
            [sys.executable, "-c",
             ("import fcntl,sys,time\n"
              f"f=open({str(lock)!r},'rb+'); fcntl.lockf(f, fcntl.LOCK_EX)\n"
              "print('held', flush=True); time.sleep(30)")],
            stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(holder.stdout.readline().strip(), "held")
            report = sf.prove_stopped(self.configs, 0.2)
            self.assertTrue(report["node_running"])
            self.assertEqual(report["verdict"], "NOT PROVEN", "running without a stop fence")
            run("stop", "--configs", str(self.configs), "--validator", VALIDATOR)
            report = sf.prove_stopped(self.configs, 0.2)
            self.assertTrue(report["verdict"].startswith("stopped: a stop fence"), report)

            def advance() -> None:
                time.sleep(0.1)
                anchor.write_text(json.dumps({"binding": "11" * 32, "epoch": 3,
                                              "token": "00" * 16, "sequence": 10}))
            import threading
            thread = threading.Thread(target=advance)
            thread.start()
            report = sf.prove_stopped(self.configs, 0.5)
            thread.join()
            self.assertFalse(report["anchors_unchanged"])
            self.assertEqual(report["verdict"], "NOT PROVEN", "an anchor advanced")
        finally:
            holder.kill()
            holder.wait()
            if holder.stdout is not None:
                holder.stdout.close()

    def test_from_log_reports_the_highest_catchain_per_shard(self) -> None:
        log = Path(self._tmp.name) / "node.log"
        log.write_text(
            "x SESSION_LIFECYCLE: created shard=-1:8000000000000000 cc_seqno=7 session_id=1\n"
            "x SESSION_LIFECYCLE: created shard=-1:8000000000000000 cc_seqno=9 session_id=2\n"
            "x SESSION_LIFECYCLE: created shard=0:8000000000000000 cc_seqno=3 session_id=3\n"
            "unrelated line\n"
        )
        self.assertEqual(sf.from_log(log), ["-1:8000000000000000:9", "0:8000000000000000:3"])


if __name__ == "__main__":
    unittest.main()
