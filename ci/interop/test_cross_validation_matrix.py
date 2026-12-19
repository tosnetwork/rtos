"""Two-way validation matrix: package index, block facts, targets, coverage."""

import struct
import tempfile
import unittest
from pathlib import Path

from cross_validation_matrix import (
    ENTRY_TAG,
    PACKAGE_MAGIC,
    applicable_mutations,
    classify_block,
    compare_archive_contexts,
    coverage,
    masterchain_top,
    missing_cells,
    package_blocks,
    select_targets,
    verdict,
)


def package(entries):
    data = struct.pack("<I", PACKAGE_MAGIC)
    for name, body in entries:
        raw = name.encode()
        data += struct.pack("<HHI", ENTRY_TAG, len(raw), len(body)) + raw + body
    return data


def block_entry(workchain, seqno):
    return (f"block_({workchain},8000000000000000,{seqno}):{'A' * 64}:{'B' * 64}", b"x")


def record(
    producer, chain, seqno, transactions=0, out_messages=0, kinds=("empty",), key_block=False
):
    return {
        "producer": producer,
        "chain": chain,
        "workchain": -1 if chain == "masterchain" else 0,
        "seqno": seqno,
        "transactions": transactions,
        "out_messages": out_messages,
        "kinds": list(kinds),
        "key_block": key_block,
        "both_accepted": True,
    }


class PackageIndex(unittest.TestCase):
    def test_lists_block_entries_and_skips_proofs(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive.pack"
            path.write_bytes(
                package(
                    [
                        block_entry(-1, 1),
                        (f"proof_(-1,8000000000000000,1):{'A' * 64}:{'B' * 64}", b"p"),
                        block_entry(0, 1),
                    ]
                )
            )
            self.assertEqual(
                package_blocks(path),
                [(-1, "8000000000000000", 1), (0, "8000000000000000", 1)],
            )

    def test_refuses_wrong_magic_and_truncated_entries(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive.pack"
            path.write_bytes(b"\0\0\0\0")
            with self.assertRaises(ValueError):
                package_blocks(path)
            path.write_bytes(package([block_entry(-1, 1)])[:-1])
            with self.assertRaises(ValueError):
                package_blocks(path)

    def test_masterchain_top_requires_a_gapless_chain(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "archive.pack"
            path.write_bytes(package([block_entry(-1, 1), block_entry(-1, 2)]))
            self.assertEqual(masterchain_top([path]), 2)
            path.write_bytes(package([block_entry(-1, 1), block_entry(-1, 3)]))
            with self.assertRaises(ValueError):
                masterchain_top([path])


class BlockFacts(unittest.TestCase):
    def test_external_and_cross_workchain_message(self):
        summary = {
            "tr_count": 2,
            "in_msg_descr": [
                {"msg_type_name": "external", "in_msg": {"dst_prefix": "-1:00"}},
                {
                    "msg_type_name": "final",
                    "in_msg": {"src_prefix": "0:11", "dst_prefix": "-1:22"},
                },
            ],
            "out_msg_descr": [],
        }
        facts = classify_block(summary)
        self.assertEqual(
            facts["kinds"], ["cross_workchain", "external", "internal", "transactions"]
        )
        self.assertEqual(facts["in_msg_types"], {"external": 1, "final": 1})

    def test_block_without_transactions_is_empty(self):
        facts = classify_block({"tr_count": 0, "in_msg_descr": [], "out_msg_descr": []})
        self.assertEqual(facts["kinds"], ["empty"])
        self.assertEqual(facts["out_messages"], 0)

    def test_same_workchain_message_is_not_cross_workchain(self):
        summary = {
            "tr_count": 1,
            "in_msg_descr": [],
            "out_msg_descr": [
                {
                    "msg_type_name": "outMsgNew",
                    "out_msg": {"src_prefix": "0:11", "dst_prefix": "0:22"},
                }
            ],
        }
        self.assertNotIn("cross_workchain", classify_block(summary)["kinds"])


class Mutations(unittest.TestCase):
    def test_defects_follow_block_contents(self):
        empty = applicable_mutations(record("rust", "workchain", 5))
        self.assertIn("mc_state_missing", empty)
        self.assertNotIn("account_block_removed", empty)
        self.assertNotIn("out_msg_removed", empty)
        full = applicable_mutations(
            record("cpp", "masterchain", 3, transactions=4, out_messages=2)
        )
        self.assertIn("transaction_duplicated", full)
        self.assertIn("out_msg_removed", full)
        self.assertNotIn("mc_state_missing", full)
        self.assertNotIn("prev_block_other", applicable_mutations(record("cpp", "workchain", 1)))

    def test_targets_cover_every_cell_and_prefer_messages(self):
        records = [
            record("cpp", "masterchain", 2, transactions=1),
            record("cpp", "masterchain", 3, transactions=1, out_messages=1),
            record("cpp", "workchain", 4),
            record("rust", "masterchain", 5, transactions=1),
            record("rust", "workchain", 6, transactions=1, out_messages=1),
            record("rust", "workchain", 7),
            record("rust", "workchain", 1, transactions=1, out_messages=1),
        ]
        chosen = [(r["producer"], r["chain"], r["seqno"]) for r in select_targets(records, 1)]
        self.assertEqual(
            chosen,
            [
                ("cpp", "masterchain", 3),
                ("cpp", "workchain", 4),
                ("rust", "masterchain", 5),
                ("rust", "workchain", 6),
            ],
        )

    def test_every_key_block_is_a_target(self):
        records = [
            record("rust", "masterchain", 2, transactions=1, out_messages=1),
            record("rust", "masterchain", 9, transactions=1, key_block=True),
            record("cpp", "masterchain", 12, transactions=1, key_block=True),
        ]
        chosen = [(r["producer"], r["seqno"]) for r in select_targets(records, 1)]
        self.assertEqual(chosen, [("rust", 9), ("cpp", 12), ("rust", 2)])


class Verdicts(unittest.TestCase):
    def test_classes(self):
        self.assertEqual(verdict({"outcome": "accepted"}), "accepted")
        self.assertEqual(verdict({"outcome": "rejected", "reason": "x"}), "refused")
        self.assertEqual(verdict({"outcome": "error", "reason": "x"}), "refused")
        self.assertEqual(verdict({"harness_error": "x"}), "harness_error")


def fixture(fixture_id, **context):
    return {"fixture_id": fixture_id, "context": {"block": "b", "states": [], **context}}


class ArchiveComparison(unittest.TestCase):
    def test_only_collated_data_may_differ(self):
        native = [fixture("mc-1", collated_data="a"), fixture("mc-2", collated_data="c")]
        rust = [fixture("mc-1", collated_data="a"), fixture("mc-2", collated_data="d")]
        result = compare_archive_contexts(native, rust)
        self.assertEqual(result["collated_data_differs"], ["mc-2"])
        self.assertEqual(result["state_proofs_differ"], [])
        self.assertEqual(result["other_differences"], [])

    def test_other_input_difference_is_reported(self):
        native = [fixture("mc-1", block="x")]
        rust = [fixture("mc-1", block="y")]
        result = compare_archive_contexts(native, rust)
        self.assertEqual(result["other_differences"], [{"fixture_id": "mc-1", "fields": ["block"]}])

    def test_state_proofs_of_the_same_blocks_may_differ(self):
        native = [fixture("mc-1", states=[{"block": "a", "state": "full"}])]
        rust = [fixture("mc-1", states=[{"block": "a", "state": "pruned"}])]
        result = compare_archive_contexts(native, rust)
        self.assertEqual(result["state_proofs_differ"], ["mc-1"])
        self.assertEqual(result["other_differences"], [])

    def test_state_of_another_block_is_reported(self):
        native = [fixture("mc-1", states=[{"block": "a", "state": "s"}])]
        rust = [fixture("mc-1", states=[{"block": "b", "state": "s"}])]
        result = compare_archive_contexts(native, rust)
        self.assertEqual(result["other_differences"], [{"fixture_id": "mc-1", "fields": ["states"]}])

    def test_different_candidate_sets_are_refused(self):
        with self.assertRaises(ValueError):
            compare_archive_contexts([fixture("mc-1")], [fixture("mc-2")])

    def test_a_missing_inner_block_is_refused(self):
        native = [fixture("mc-1"), fixture("mc-2"), fixture("mc-3")]
        rust = [fixture("mc-1"), fixture("mc-3")]
        with self.assertRaises(ValueError):
            compare_archive_contexts(native, rust)

    def test_a_trailing_run_may_be_one_sided(self):
        native = [fixture("mc-1"), fixture("base-1"), fixture("base-2"), fixture("base-3")]
        rust = [fixture("mc-1"), fixture("mc-2"), fixture("base-1")]
        result = compare_archive_contexts(native, rust)
        self.assertEqual(result["candidates"], 2)
        self.assertEqual(result["native_only_tail"], ["base-2", "base-3"])
        self.assertEqual(result["rust_only_tail"], ["mc-2"])


class Coverage(unittest.TestCase):
    def matrix(self):
        records = [
            record(p, c, 2, transactions=1, kinds=("transactions", "external"))
            for p in ("cpp", "rust")
            for c in ("masterchain", "workchain")
        ]
        mutants = [
            {"producer": p, "chain": c, "mutation": "created_by_other", "both_refused_same_class": True}
            for p in ("cpp", "rust")
            for c in ("masterchain", "workchain")
        ]
        return records, mutants

    def test_complete_matrix_has_nothing_missing(self):
        records, mutants = self.matrix()
        cells = coverage(records, mutants)
        self.assertEqual(missing_cells(cells, ["rust/workchain/external"]), [])

    def test_red_disagreeing_mutant_leaves_its_cell_open(self):
        records, mutants = self.matrix()
        mutants[3]["both_refused_same_class"] = False
        self.assertEqual(
            missing_cells(coverage(records, mutants), []),
            ["rust/workchain: no corrupted candidate refused by both"],
        )

    def test_red_unaccepted_block_and_absent_kind(self):
        records, mutants = self.matrix()
        records[0]["both_accepted"] = False
        missing = missing_cells(coverage(records, mutants), ["cpp/workchain/cross_workchain"])
        self.assertIn("cpp/masterchain: not every block accepted by both", missing)
        self.assertIn("cpp/workchain/cross_workchain: no such block", missing)


if __name__ == "__main__":
    unittest.main()
