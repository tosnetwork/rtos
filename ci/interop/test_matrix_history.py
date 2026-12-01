"""Admission controls shared by direct and historical workchain samples."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import mixed_matrix
from mixed_matrix import record_workchain_creator, require_history_scope


class MatrixHistoryTests(unittest.TestCase):
    def test_scope_requires_every_prerequisite(self):
        good = {
            "workchain_creator_history": True,
            "cpp_count": 1,
            "verify_certificates": True,
            "verify_workchain": True,
        }
        for count in [3, 4, 6]:
            require_history_scope(SimpleNamespace(**good), count)
        for field, value in [
            ("cpp_count", 0),
            ("verify_certificates", False),
            ("verify_workchain", False),
        ]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                require_history_scope(SimpleNamespace(**{**good, field: value}), 4)
        for count in [0, 1, 2, 5, 7]:
            with self.assertRaises(ValueError):
                require_history_scope(SimpleNamespace(**good), count)

    def test_masterchain_history_requires_the_same_native_full_state_prerequisites(
        self,
    ):
        good = {
            "workchain_creator_history": False,
            "masterchain_creator_history": True,
            "cpp_count": 1,
            "verify_certificates": True,
            "verify_workchain": True,
        }
        for count in [3, 4, 6]:
            require_history_scope(SimpleNamespace(**good), count)
            for key, value in [
                ("cpp_count", 0),
                ("verify_certificates", False),
                ("verify_workchain", False),
            ]:
                with self.subTest(count=count, key=key), self.assertRaises(ValueError):
                    require_history_scope(
                        SimpleNamespace(**{**good, key: value}), count
                    )

    def test_disabled_history_preserves_existing_modes(self):
        require_history_scope(SimpleNamespace(workchain_creator_history=False), 6)

    def test_full_committee_cli_rejects_missing_checks_or_genesis_without_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "manifest.json").write_text(
                json.dumps({"cpp_source_commit": "reference"})
            )
            for count in [3, 6]:
                for omission in [
                    "certificates",
                    "workchain",
                    "expected_zerostate",
                    "expected_workchain_zerostate",
                ]:
                    with self.subTest(count=count, omission=omission):
                        profile = {
                            "schema": 1,
                            "cpp_revision": "reference",
                            "validator_count": count,
                            "shard_validators": count,
                            "expected_zerostate": {},
                            "expected_workchain_zerostate": {},
                        }
                        if omission.startswith("expected_"):
                            profile[omission] = None
                        (root / "profile.json").write_text(json.dumps(profile))
                        argv = [
                            "mixed_matrix.py",
                            "--snapshot",
                            str(root),
                            "--rust-node",
                            "unused",
                            "--validator-preparer",
                            "unused",
                            "--block-checker",
                            "unused",
                            "--rust-revision",
                            "unused",
                            "--cpp-count",
                            "1",
                            "--output",
                            str(root / "never"),
                            "--genesis-profile",
                            str(root / "profile.json"),
                        ]
                        if omission != "certificates":
                            argv.append("--verify-certificates")
                        if omission != "workchain":
                            argv.append("--verify-workchain")
                        reason = (
                            "Freeze both"
                            if omission.startswith("expected_")
                            else "requires certificates"
                        )
                        with (
                            patch("sys.argv", argv),
                            patch.object(
                                mixed_matrix,
                                "require_cpp_baseline",
                                side_effect=AssertionError("guard bypassed"),
                            ),
                            self.assertRaisesRegex(SystemExit, reason),
                        ):
                            mixed_matrix.main()
                        self.assertFalse((root / "never").exists())

    def test_creator_and_local_collation_are_required(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            check = {
                "created_by": "rust-id",
                "block": {
                    "workchain": 0,
                    "shard": str(-(1 << 63)),
                    "seqno": 3,
                    "root_hash": "root",
                    "file_hash": "file",
                },
            }
            expected = {"rust-id": ("rust", 2)}
            nodes = [{"index": 2, "directory": root}]
            keys, creators = set(), {}
            log = root / "node.log"
            log.write_text(
                "(0:8000000000000000, 2): ValidatorGroup::on_generate_slot: Collation successful\n"
            )
            with self.assertRaisesRegex(RuntimeError, "local collation"):
                record_workchain_creator(
                    check, root, {"seqno": 7}, expected, nodes, keys, creators, root
                )
            self.assertFalse(keys)
            self.assertFalse(creators)
            log.write_text(
                "(0:8000000000000000, 3): ValidatorGroup::on_generate_slot: Collation successful\n"
            )
            record_workchain_creator(
                check, root, {"seqno": 7}, expected, nodes, keys, creators, root
            )
            self.assertEqual(creators["rust-id"]["masterchain_anchor"], {"seqno": 7})
            self.assertEqual(creators["rust-id"]["sample_directory"], str(root))
            self.assertEqual(len(keys), 1)
            with self.assertRaisesRegex(RuntimeError, "unexpected creator"):
                record_workchain_creator(
                    {**check, "created_by": "unknown"},
                    root,
                    {"seqno": 7},
                    expected,
                    nodes,
                    keys,
                    creators,
                    root,
                )


if __name__ == "__main__":
    unittest.main()
