"""Mixed role matrix: plan, native/Rust log parsing, leader schedule and role coverage."""

import base64
import copy
import json
import unittest
from pathlib import Path

from role_matrix_fixture import (
    ROLE_MATRIX_PLAN,
    compile_role_matrix,
    native_certificates,
    native_groups,
    role_matrix_plan,
    rust_votes,
    schedule_entries,
    session_orders,
    skipped_window,
)

PROFILE = json.loads(
    (Path(__file__).with_name("testnet-v17-role-matrix.json")).read_text()
)
IDS = [base64.b64encode(bytes([i]) * 32).decode() for i in range(4)]
MEMBER_OF = {v: i for i, v in enumerate(IDS)}
ORDER = [2, 0, 3, 1]
SESSION = base64.b64encode(bytes([9]) * 32).decode()
WEIGHTS = {0: 20, 1: 30, 2: 25, 3: 15}
HASH = base64.b64encode(bytes([7]) * 32).decode()


def native_line(cc, body, bitmap, stamp="2026-12-19 10:00:00.000000001"):
    return (
        f"\x1b[1;36m[ 3][t 2][{stamp}][pool.cpp:1201][!valgroup(-1,8000000000000000).{cc}.SimplexPool]"
        f"\tObtained certificate for {body}: {bitmap}\x1b[0m"
    )


def checked(slot, creator, signers, kind="ordinary", parent=None, seqno=5):
    return {
        "block": {"seqno": seqno},
        "gen_catchain_seqno": 1,
        "gen_utime": 100,
        "created_by": IDS[creator],
        "verified_final_certificates": [
            {
                "session_validators": [
                    {"validator_id": IDS[i], "weight": WEIGHTS[i]} for i in ORDER
                ],
                "slot": slot,
                "candidate_kind": kind,
                "empty_parent_slot": parent,
                "session_id": SESSION,
                "candidate_hash": "07" * 32,
                "source": "cpp-0",
                "validator_ids": [IDS[i] for i in signers],
                "verified_weight": sum(WEIGHTS[i] for i in signers),
            }
        ],
    }


class RoleMatrixTests(unittest.TestCase):
    def test_frozen_profile_is_the_declared_mixed_unequal_case(self):
        self.assertEqual(role_matrix_plan(PROFILE, 2), ROLE_MATRIX_PLAN)
        self.assertIsNone(role_matrix_plan({**PROFILE, "role_matrix": None}, 2))
        for cpp in (0, 1, 3, 4):
            with self.assertRaises(ValueError):
                role_matrix_plan(PROFILE, cpp)
        for key, value in [
            ("stall_members", [1]),
            ("standstill_members", [1, 3]),
            ("observe_seconds", 6),
            ("settle_seconds", 4.0),
            ("stall_members", [0, 2]),
            ("loopback_impairments", ["delay"]),
            ("loopback_impairments", ["delay", "duplicate", "loss"]),
            ("loopback_impairments", [1, 2, 3]),
        ]:
            with self.assertRaises(ValueError):
                role_matrix_plan(
                    {**PROFILE, "role_matrix": {**ROLE_MATRIX_PLAN, key: value}}, 2
                )
        with self.assertRaises(ValueError):
            role_matrix_plan(
                {**PROFILE, "validator_weights": {"0": 17, "1": 17, "2": 17, "3": 17}},
                2,
            )
        with self.assertRaises(ValueError):
            role_matrix_plan({**PROFILE, "threshold_fault": {}}, 2)
        extra = copy.deepcopy(PROFILE)
        extra["role_matrix"]["extra"] = 1
        with self.assertRaises(ValueError):
            role_matrix_plan(extra, 2)

    def test_native_certificate_lines_keep_kind_slot_hash_and_signers(self):
        text = "\n".join(
            [
                native_line(1, f"NotarizeVote{{id={{4, {HASH}, ?}}}}", "VV.V"),
                native_line(1, "SkipVote{slot=5}", "V.VV"),
                native_line(1, f"FinalizeVote{{id={{4, {HASH}, ?}}}}", "VVV."),
                native_line(1, "SkipVote{slot=6}", "V.VV").replace("(-1,", "(0,"),
            ]
        )
        rows = native_certificates(text)
        self.assertEqual(
            [(r["kind"], r["slot"], r["signers"]) for r in rows],
            [
                ("notarize", 4, [0, 1, 3]),
                ("skip", 5, [0, 2, 3]),
                ("finalize", 4, [0, 1, 2]),
            ],
        )
        self.assertEqual(rows[0]["candidate_hash"], "07" * 32)
        self.assertIsNone(rows[1]["candidate_hash"])

    def test_native_group_position_is_unique_per_masterchain_session(self):
        line = (
            "[!valgroup(-1,8000000000000000).{cc}.SimplexPool]\tValidator group started. "
            "We are validator {i} at X= with weight 20 out of 90"
        )
        self.assertEqual(
            native_groups(line.format(cc=1, i=2)),
            {1: {"index": 2, "weight": 20, "total_weight": 90}},
        )
        with self.assertRaises(RuntimeError):
            native_groups(line.format(cc=1, i=2) + "\n" + line.format(cc=1, i=3))

    def test_rust_vote_trace_keeps_session_kind_and_slot(self):
        session = "0a" * 32
        text = "\n".join(
            [
                f"Session {session} broadcast_vote: Notarize(NotarizeVote {{ slot: s12, block_hash: 00 }})",
                f"Session {session} broadcast_vote: Skip(SkipVote {{ slot: s13 }})",
                f"Session {session} broadcast_vote: Finalize(FinalizeVote {{ slot: s12, block_hash: 00 }})",
                f"Session {session} broadcast_vote: Skip(SkipVote {{ slot: s1x }})",
            ]
        )
        self.assertEqual(
            [(v["kind"], v["slot"]) for v in rust_votes(text)],
            [("notarize", 12), ("skip", 13), ("finalize", 12)],
        )

    def test_ordinary_blocks_must_follow_the_verified_leader_schedule(self):
        (entry,) = schedule_entries(checked(9, ORDER[2], [0, 1, 2]), MEMBER_OF, 4)
        self.assertEqual(
            (entry["window"], entry["scheduled_member"], entry["signers"]),
            (2, 3, [0, 1, 2]),
        )
        with self.assertRaises(RuntimeError):
            schedule_entries(checked(9, ORDER[1], [0, 1, 2]), MEMBER_OF, 4)
        # An empty candidate finalizes an earlier block; its leader slot is the parent slot.
        (entry,) = schedule_entries(
            checked(9, ORDER[0], [0, 1, 2], "empty", 1), MEMBER_OF, 4
        )
        self.assertEqual(entry["leader_slot"], 1)
        wrong = checked(9, ORDER[2], [0, 1, 2])
        wrong["verified_final_certificates"][0]["session_validators"].pop()
        with self.assertRaises(RuntimeError):
            schedule_entries(wrong, MEMBER_OF, 4)

    def test_one_catchain_session_has_one_identity_and_order(self):
        entries = schedule_entries(checked(9, ORDER[2], [0, 1, 2]), MEMBER_OF, 4)
        self.assertEqual(session_orders(entries), {1: (SESSION, ORDER)})
        other = dict(entries[0], session_order=list(reversed(ORDER)))
        with self.assertRaises(RuntimeError):
            session_orders(entries + [other])

    def test_stalled_leader_window_requires_every_slot_without_the_leader(self):
        orders = {1: (SESSION, ORDER)}
        stalled = ORDER[1]  # leads windows 1, 5, ...
        skip = lambda slot, bits, stamp="2026-12-19 10:00:01.0": native_certificates(
            native_line(1, f"SkipVote{{slot={slot}}}", bits, stamp)
        )[0]
        live = "".join("." if m == stalled else "V" for m in ORDER)
        rows = [skip(s, live) for s in range(4, 8)]
        window = skipped_window(
            rows,
            orders,
            stalled,
            4,
            60,
            WEIGHTS,
            "2026-12-19 10:00:00",
            "2026-12-19 10:00:02",
        )
        self.assertEqual((window["window"], window["slots"]), (1, [4, 5, 6, 7]))
        self.assertIsNone(
            skipped_window(
                rows[:3],
                orders,
                stalled,
                4,
                60,
                WEIGHTS,
                "2026-12-19 10:00:00",
                "2026-12-19 10:00:02",
            )
        )
        self.assertIsNone(
            skipped_window(
                rows,
                orders,
                stalled,
                4,
                60,
                WEIGHTS,
                "2026-12-19 10:00:02",
                "2026-12-19 10:00:03",
            )
        )
        with self.assertRaises(RuntimeError):
            skipped_window(
                rows + [skip(8, "VVVV")],
                orders,
                stalled,
                4,
                60,
                WEIGHTS,
                "2026-12-19 10:00:00",
                "2026-12-19 10:00:02",
            )
        light = "".join("V" if m == 3 else "." for m in ORDER)
        with self.assertRaises(RuntimeError):
            skipped_window(
                rows + [skip(9, light)],
                orders,
                stalled,
                4,
                60,
                WEIGHTS,
                "2026-12-19 10:00:00",
                "2026-12-19 10:00:02",
            )

    def test_every_member_needs_leader_and_every_vote_role_in_every_view(self):
        orders = {1: (SESSION, ORDER)}
        entries = [
            e
            for m in range(4)
            for e in schedule_entries(
                checked(ORDER.index(m) * 4, m, [0, 1, 2, 3]), MEMBER_OF, 4
            )
        ]
        full = "".join("V" for _ in ORDER)
        rows = native_certificates(
            "\n".join(
                native_line(1, body, full)
                for body in [
                    f"NotarizeVote{{id={{4, {HASH}, ?}}}}",
                    f"FinalizeVote{{id={{4, {HASH}, ?}}}}",
                    "SkipVote{slot=5}",
                ]
            )
        )
        session = base64.b64decode(SESSION).hex()
        votes = [
            {"session_hex": session, "kind": k, "slot": 1}
            for k in ("notarize", "finalize", "skip")
        ]
        matrix, missing = compile_role_matrix(
            entries, {"cpp-0": rows, "cpp-1": rows}, {2: votes, 3: votes}, orders, 4, 2
        )
        self.assertEqual(missing, [])
        self.assertEqual(matrix["2"]["own_skip_votes"], 1)
        _, missing = compile_role_matrix(
            entries[1:],
            {"cpp-0": rows, "cpp-1": rows[:2]},
            {2: votes, 3: votes[:2]},
            orders,
            4,
            2,
        )
        self.assertEqual(
            sorted(missing),
            sorted(
                [
                    f"{entries[0]['creator_member']}:leader",
                    "0:native_skip",
                    "1:native_skip",
                    "2:native_skip",
                    "3:native_skip",
                    "3:own_skip",
                ]
            ),
        )
        _, missing = compile_role_matrix(
            entries,
            {"cpp-0": rows},
            {2: [dict(v, session_hex="00" * 32) for v in votes], 3: votes},
            orders,
            4,
            2,
        )
        self.assertEqual(
            sorted(missing), ["2:own_finalize", "2:own_notarize", "2:own_skip"]
        )
        narrow = [dict(r, width=3) for r in rows]
        with self.assertRaises(RuntimeError):
            compile_role_matrix(
                entries, {"cpp-0": narrow}, {2: votes, 3: votes}, orders, 4, 2
            )
        # Members 0 and 3 are half the count but 35 of 90 weight: no quorum.
        light = "".join("V" if m in (0, 3) else "." for m in ORDER)
        thin = native_certificates(native_line(1, "SkipVote{slot=5}", light))
        compile_role_matrix(entries, {"cpp-0": thin}, {}, orders, 4, 2)
        with self.assertRaises(RuntimeError):
            compile_role_matrix(entries, {"cpp-0": thin}, {}, orders, 4, 2, WEIGHTS)

    def test_final_weight_is_the_sum_of_distinct_signer_weights(self):
        good = checked(9, ORDER[2], [0, 2, 3])
        self.assertEqual(schedule_entries(good, MEMBER_OF, 4)[0]["verified_weight"], 60)
        duplicate = copy.deepcopy(good)
        cert = duplicate["verified_final_certificates"][0]
        cert["validator_ids"].append(IDS[3])
        cert["verified_weight"] += WEIGHTS[3]
        counted = copy.deepcopy(good)
        counted["verified_final_certificates"][0]["verified_weight"] = 3
        short = checked(9, ORDER[2], [0, 3])
        for bad in (duplicate, counted, short):
            with self.assertRaises(RuntimeError):
                schedule_entries(bad, MEMBER_OF, 4)


if __name__ == "__main__":
    unittest.main()
