"""Weighted group: plan, minority certificates, native/Rust log parsing and empty chains."""

import base64
import copy
import json
import unittest
from pathlib import Path

from weighted_group_fixture import (
    WEIGHTED_GROUP_PLAN,
    WEIGHTED_GROUP_WEIGHTS,
    analyze_empty_chain,
    merged_candidates,
    native_candidates,
    native_certificate_ids,
    native_generated_empties,
    require_minority_certificate,
    rust_generated_empties,
    rust_notarizations,
    weighted_group_plan,
    weighted_native_certificates,
)

PROFILE = json.loads(
    (Path(__file__).with_name("testnet-v17-weighted-group.json")).read_text()
)
ORDER = [3, 0, 5, 1, 4, 2]
SESSION = base64.b64encode(bytes([9]) * 32).decode()
SESSION_HEX = "09" * 32
ORDERS = {1: (SESSION, ORDER)}
BLOCK = "(-1,8000000000000000,{}):" + "A" * 64 + ":" + "B" * 64


def b64(byte):
    return base64.b64encode(bytes([byte]) * 32).decode()


def candidate_line(slot, byte, parent, leader, seqno, empty=False, cc=1):
    parent_text = "none" if parent is None else f"{{{parent[0]}, {b64(parent[1])}, ?}}"
    block = BLOCK.format(seqno)
    body = (
        f"{block} (referenced)"
        if empty
        else f"BlockCandidate{{id={block}, block_size=1, collated_size=2, "
        f"collated_file_hash={b64(1)}, pubkey={b64(2)}}}"
    )
    return (
        f"\x1b[1;36m[ 3][t 2][2026-12-19 10:00:00.000000001][BusRuntime.h:238]"
        f"[!valgroup(-1,8000000000000000).{cc}.PrivateOverlay]\tPublished event "
        f"tos::validator::consensus::CandidateReceived@0x7{{candidate=Candidate{{id={{{slot}, "
        f"{b64(byte)}, ?}}, parent={parent_text}, leader=validator {leader}, block={body}}}}} "
        f"on valgroup(-1,8000000000000000).{cc} bus\x1b[0m"
    )


def certificate_line(kind, slot, byte, bitmap, cc=1):
    return (
        f"[ 3][t 2][2026-12-19 10:00:01.000000001][pool.cpp:1201]"
        f"[!valgroup(-1,8000000000000000).{cc}.SimplexPool]\tObtained certificate for "
        f"{kind}{{id={{{slot}, {b64(byte)}, ?}}}}: {bitmap}"
    )


def rust_notarize(slot, byte):
    return (
        f"Session {SESSION_HEX} broadcast_vote: Notarize(NotarizeVote {{ slot: s{slot}, "
        f"block_hash: {bytes([byte]).hex() * 32} }})"
    )


def bitmap(members):
    return "".join("V" if ORDER[i] in members else "." for i in range(len(ORDER)))


# Slots per window 4: window 0 leader ORDER[0]=3 (Rust), window 1 leader ORDER[1]=0 (native).
TREE = [
    candidate_line(0, 10, None, 0, 1),  # Rust 3 ordinary MC1
    candidate_line(1, 11, (0, 10), 0, 1, empty=True),  # Rust-led empty
    candidate_line(2, 12, (1, 11), 0, 1, empty=True),  # chained empty
    candidate_line(4, 13, (2, 12), 1, 2),  # native 0 ordinary on an empty parent
    candidate_line(5, 14, (4, 13), 1, 2, empty=True),  # native-led empty
]
CERTS = [
    certificate_line("NotarizeVote", 1, 11, bitmap([0, 1, 5])),
    certificate_line("NotarizeVote", 5, 14, bitmap([0, 5, 3, 4, 1])),
    certificate_line("FinalizeVote", 4, 13, bitmap([0, 1, 5])),
]
RUST = {
    3: {(SESSION_HEX, 5, "0e" * 32)},
    4: {(SESSION_HEX, 5, "0e" * 32)},
    5: {(SESSION_HEX, 5, "0e" * 32)},
}


def analyze(tree=TREE, certs=CERTS, rust=RUST):
    text = "\n".join(tree + certs)
    return analyze_empty_chain(
        {"cpp-0": native_candidates(text), "cpp-1": native_candidates(text)},
        {"cpp-0": native_certificate_ids(text)},
        rust,
        {},
        {},
        ORDERS,
        [],
        3,
        4,
    )


class WeightedGroupTests(unittest.TestCase):
    def test_plan_accepts_the_declared_case_only(self):
        self.assertEqual(weighted_group_plan(PROFILE, 3), WEIGHTED_GROUP_PLAN)
        self.assertIsNone(weighted_group_plan({**PROFILE, "weighted_group": None}, 3))
        with self.assertRaisesRegex(ValueError, "three native and three Rust"):
            weighted_group_plan(PROFILE, 2)
        heavy_native = copy.deepcopy(PROFILE)
        heavy_native["validator_weights"] = {
            "0": 30,
            "1": 6,
            "2": 6,
            "3": 6,
            "4": 4,
            "5": 8,
        }
        with self.assertRaisesRegex(ValueError, "8/6/6/6/4/30"):
            weighted_group_plan(heavy_native, 3)
        for key, value in [
            ("minority_live", [0, 1, 2, 5]),
            ("majority_pause", [4]),
            ("observe_seconds", 12.0),
            ("high_weight_member", 0),
        ]:
            profile = copy.deepcopy(PROFILE)
            profile["weighted_group"][key] = value
            with self.assertRaises(ValueError):
                weighted_group_plan(profile, 3)
        combined = {**PROFILE, "role_matrix": {}}
        with self.assertRaisesRegex(ValueError, "separate declared case"):
            weighted_group_plan(combined, 3)

    def test_declared_weights_separate_count_and_weight(self):
        weights = WEIGHTED_GROUP_WEIGHTS
        self.assertEqual(sum(weights.values()), 60)
        self.assertEqual(sum(weights[i] for i in [0, 1, 5]), 44)
        self.assertEqual(sum(weights[i] for i in range(5)), 30)

    def test_minority_certificate_must_be_exactly_the_live_members(self):
        entry = {"seqno": 9, "signers": [0, 1, 5], "verified_weight": 44}
        require_minority_certificate(entry, [0, 1, 5], WEIGHTED_GROUP_WEIGHTS)
        for wrong in [
            {**entry, "signers": [0, 1, 2, 5]},
            {**entry, "verified_weight": 3},
            {**entry, "signers": [0, 5]},
        ]:
            with self.assertRaisesRegex(RuntimeError, "exactly the live minority"):
                require_minority_certificate(wrong, [0, 1, 5], WEIGHTED_GROUP_WEIGHTS)

    def test_native_certificates_are_weighted_not_counted(self):
        rows = [
            {"catchain_seqno": 1, "kind": "finalize", "signers": [1, 2, 3], "width": 6},
            {
                "catchain_seqno": 1,
                "kind": "skip",
                "signers": [0, 1, 2, 3, 4],
                "width": 6,
            },
        ]
        # ORDER[1..3] = members 0, 5, 1: three signers at weight 44.
        below = weighted_native_certificates(
            {"cpp-0": rows}, ORDERS, WEIGHTED_GROUP_WEIGHTS, 5, 6
        )
        self.assertEqual(below, {"cpp-0": 1})
        # Five low-weight members are a count majority without the weighted quorum.
        majority = [
            {
                "catchain_seqno": 1,
                "kind": "skip",
                "signers": [0, 1, 3, 4, 5],
                "width": 6,
            }
        ]
        with self.assertRaisesRegex(RuntimeError, "weighted quorum"):
            weighted_native_certificates(
                {"cpp-0": majority}, ORDERS, WEIGHTED_GROUP_WEIGHTS, 5, 6
            )

    def test_log_parsers(self):
        rows = native_candidates("\n".join(TREE))
        self.assertEqual(
            [r["kind"] for r in rows],
            ["ordinary", "empty", "empty", "ordinary", "empty"],
        )
        self.assertIsNone(rows[0]["parent"])
        self.assertEqual(rows[1]["parent"], [0, "0a" * 32])
        self.assertEqual(rows[3]["block"], BLOCK.format(2))
        certs = native_certificate_ids("\n".join(CERTS))
        self.assertEqual(certs[0]["kind"], "notarize")
        self.assertEqual(certs[2]["hash"], "0d" * 32)
        self.assertEqual(
            rust_notarizations(rust_notarize(5, 14)), {(SESSION_HEX, 5, "0e" * 32)}
        )
        native = (
            "[!valgroup(-1,8000000000000000).1.BlockProducer]\tGenerating an empty "
            "block for slot 7: new_seqno=3"
        )
        self.assertEqual(native_generated_empties(native), [(1, 7)])
        rust = (
            f"Session {SESSION_HEX} invoke_collation: generating EMPTY block for slot s9! x\n"
            f"Session {SESSION_HEX[:8]} emit_slot_filler: real collation (request_id=4, "
            "dispatched slot 10) overran slot 11; publishing"
        )
        self.assertEqual(
            rust_generated_empties(rust), [(SESSION_HEX[:8], 9), (SESSION_HEX[:8], 11)]
        )

    def test_empty_chain_closes_across_implementations(self):
        receipt, missing = analyze()
        self.assertEqual(missing, [])
        self.assertEqual(receipt["rust_led_empties_notarized_by_native"], 1)
        self.assertEqual(
            receipt["cpp_led_empties_notarized_by_rust"], {"3": 1, "4": 1, "5": 1}
        )
        self.assertEqual(receipt["empty_chains"], 1)
        self.assertEqual(receipt["finalized_ordinary_on_empty_parent"], 1)

    def test_empty_chain_reports_each_missing_link(self):
        _, missing = analyze(certs=[], rust={3: set(), 4: set(), 5: set()})
        self.assertEqual(
            missing,
            [
                "rust_led_empty_notarized_by_native",
                "cpp_led_empty_notarized_by_rust_3",
                "cpp_led_empty_notarized_by_rust_4",
                "cpp_led_empty_notarized_by_rust_5",
                "finalized_ordinary_on_empty_parent",
            ],
        )
        _, missing = analyze(tree=[TREE[0], TREE[1], TREE[3]])
        self.assertIn("empty_parent_of_empty", missing)

    def test_empty_must_reference_the_block_its_parent_resolves_to(self):
        wrong = list(TREE)
        wrong[1] = candidate_line(1, 11, (0, 10), 0, 7, empty=True)
        with self.assertRaisesRegex(RuntimeError, "parent does not resolve"):
            analyze(tree=wrong)

    def test_ordinary_on_empty_parent_continues_the_referenced_block(self):
        wrong = list(TREE)
        wrong[3] = candidate_line(4, 13, (2, 12), 1, 5)
        with self.assertRaisesRegex(RuntimeError, "does not continue"):
            analyze(tree=wrong)

    def test_off_schedule_leader_and_node_disagreement_are_refused(self):
        wrong = list(TREE)
        wrong[0] = candidate_line(0, 10, None, 2, 1)
        with self.assertRaisesRegex(RuntimeError, "off-schedule leader"):
            analyze(tree=wrong)
        a = native_candidates(TREE[1])
        b = native_candidates(candidate_line(1, 11, (0, 10), 0, 9, empty=True))
        with self.assertRaisesRegex(RuntimeError, "disagree"):
            merged_candidates({"cpp-0": a, "cpp-1": b})


if __name__ == "__main__":
    unittest.main()
