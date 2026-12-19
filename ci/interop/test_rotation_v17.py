#!/usr/bin/env python3
"""The rotation fixture runs the v17 references: their native successors
receive a never-signed signing ledger before their first start."""
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import rotation_fixture as rotation
from cpp_baseline import V17_CPP_REVISION

V16_REVISION = "ed8e0a80bdafede324d97b041fa4174e0a5dce33"


def fake_tool(directory, code=0):
    """A stand-in for the production key tool that records its arguments."""
    path = Path(directory) / "tos-pq-consensus-key"
    path.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$@" > "{directory}/argv"\n'
        f'[ {code} -eq 0 ] && echo "signing ledger created complete" || echo refused >&2\n'
        f"exit {code}\n"
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def genesis():
    return SimpleNamespace(
        masterchain=SimpleNamespace(root_hash=b"\x11" * 32, file_hash=b"\x22" * 32)
    )


def node(directory, initial=False, held=True):
    return SimpleNamespace(
        _directory=Path(directory),
        is_initial_validator=initial,
        pq_initial_validator=SimpleNamespace(validator_id=b"\x33" * 32) if held else None,
    )


class RotationV17Tests(unittest.TestCase):
    def test_signing_ledger_is_required_only_on_the_v17_references(self):
        self.assertTrue(
            rotation.signing_ledger_required(
                {"global_version": 17, "cpp_revision": V17_CPP_REVISION}
            )
        )
        self.assertTrue(
            rotation.signing_ledger_required(
                {"global_version": 17,
                 "cpp_revision": "5e1418b62a5663e28269bf7139fba97f408789d2"}
            )
        )
        self.assertFalse(
            rotation.signing_ledger_required(
                {"global_version": 16, "cpp_revision": V16_REVISION}
            )
        )

    def test_ceremony_runs_the_production_tool_on_the_successor(self):
        with tempfile.TemporaryDirectory() as tmp:
            network = SimpleNamespace(install=SimpleNamespace(pq_consensus_key_exe=fake_tool(tmp)))
            receipt = rotation.successor_ceremony(network, node(tmp), genesis())
            argv = (Path(tmp) / "argv").read_text().split()
            self.assertEqual(
                argv,
                ["init-signing-ledger", "--genesis-ceremony", tmp, "33" * 32, "11" * 32,
                 "22" * 32],
            )
            self.assertEqual(receipt["validator_id"], "33" * 32)
            self.assertIn("signing ledger created complete", receipt["receipt"])

    def test_ceremony_refuses_initial_members_and_tool_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            network = SimpleNamespace(install=SimpleNamespace(pq_consensus_key_exe=fake_tool(tmp)))
            for member in [node(tmp, initial=True), node(tmp, held=False)]:
                with self.assertRaises(RuntimeError):
                    rotation.successor_ceremony(network, member, genesis())
            self.assertFalse(os.path.exists(Path(tmp) / "argv"))
        with tempfile.TemporaryDirectory() as tmp:
            network = SimpleNamespace(
                install=SimpleNamespace(pq_consensus_key_exe=fake_tool(tmp, code=1))
            )
            with self.assertRaisesRegex(RuntimeError, "refused"):
                rotation.successor_ceremony(network, node(tmp), genesis())


if __name__ == "__main__":
    unittest.main()
