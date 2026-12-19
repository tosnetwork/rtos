"""Adversary matrix: plan, per-session log judging and exited-leader windows."""

import base64
import copy
import json
import unittest
from pathlib import Path

from adversary_fixture import (
    ADVERSARY_PLAN,
    adversary_plan,
    exited_leader_windows,
    judge_certificate_first,
    judge_forgeries,
    judge_late_invalid,
    native_lines,
)

PROFILE = json.loads(
    (Path(__file__).with_name("testnet-v17-adversary-matrix.json")).read_text()
)
SESSION = "5f" * 32
OTHER = "7f" * 32
HASH = "07" * 32
BAD = "0b" * 32
STAMP = "2026-12-19 10:00:{:02}.000000001"
SENT_MS = 1797674400000  # 2026-12-19 10:00:00 UTC


def native(cc, body, second, source="pool.cpp:539"):
    return (
        f"\x1b[1;33m[ 2][t 1][{STAMP.format(second)}][{source}]"
        f"[!valgroup(-1,8000000000000000).{cc}.SimplexPool]\t{body}\x1b[0m"
    )


def obtained(cc, body, bitmap, second):
    return native(
        cc, f"Obtained certificate for {body}: {bitmap}", second, "pool.cpp:1201"
    )


def rust(second, body, session=SESSION):
    return f"{STAMP.format(second)[:26]} Session {session} {body}"


def forgery(
    sequence, kind, vote, slot, valid, second, cc=1, session=SESSION, hash_=None
):
    return {
        "sequence": sequence,
        "forgery": kind,
        "vote": vote,
        "slot": slot,
        "candidate_hash": hash_,
        "claimed_weight": 75,
        "valid_distinct_weight": 75 if valid else 45,
        "expected_valid": valid,
        "sent_at_unix_ms": SENT_MS + second * 1000,
        "catchain_seqno": cc,
        "session_id": session,
    }


class PlanTest(unittest.TestCase):
    def test_declared_profile_is_accepted(self):
        self.assertEqual(adversary_plan(PROFILE, 2), ADVERSARY_PLAN)

    def test_changed_plan_or_shared_case_is_refused(self):
        changed = copy.deepcopy(PROFILE)
        changed["adversary_matrix"]["forgeries"].pop()
        with self.assertRaises(ValueError):
            adversary_plan(changed, 2)
        shared = copy.deepcopy(PROFILE)
        shared["role_matrix"] = {}
        with self.assertRaises(ValueError):
            adversary_plan(shared, 2)
        with self.assertRaises(ValueError):
            adversary_plan(PROFILE, 1)

    def test_absent_plan_is_inert(self):
        plain = copy.deepcopy(PROFILE)
        del plain["adversary_matrix"]
        self.assertIsNone(adversary_plan(plain, 2))


class NativeLinesTest(unittest.TestCase):
    def test_only_the_named_session_is_read(self):
        text = "\n".join(
            [
                native(1, "Dropping bad certificate from X : [Error]", 1),
                native(2, "Dropping bad certificate from X : [Error]", 2),
                native(1, "Validator group started", 3),
            ]
        )
        rows = native_lines(text, "Dropping bad certificate from", 1)
        self.assertEqual([r["time"] for r in rows], [STAMP.format(1)])


class ForgeryJudgeTest(unittest.TestCase):
    def logs(self, refuse_second=7, control_bitmap="VV.V"):
        texts = {
            "cpp-0": "\n".join(
                [
                    obtained(1, "SkipVote{slot=30}", control_bitmap, 1),
                    native(
                        1,
                        "Dropping bad certificate from X : [Error : 0 : Not enough]",
                        refuse_second,
                    ),
                ]
            )
        }
        verdicts = "\n".join(
            [
                rust(
                    refuse_second,
                    "on_certificate: REJECTED from source_idx=Some(v001): Not enough",
                )
            ]
        )
        return texts, verdicts

    def sent(self):
        return [
            forgery(1, "valid_quorum", "skip", 30, True, 0),
            forgery(2, "below_quorum", "finalize", 46, False, 6),
        ]

    def test_refusals_and_the_control_are_judged_per_window(self):
        texts, verdicts = self.logs()
        result = judge_forgeries(self.sent(), texts, verdicts, 6)
        self.assertEqual(len(result[1]["native"]["cpp-0"]["refusals"]), 1)
        self.assertEqual(len(result[1]["rust_refusals"]), 1)

    def test_a_missing_native_refusal_fails(self):
        texts, verdicts = self.logs(refuse_second=13)
        with self.assertRaisesRegex(RuntimeError, "0 refusals"):
            judge_forgeries(self.sent(), texts, verdicts, 6)

    def test_a_refusal_in_another_session_does_not_count(self):
        texts, verdicts = self.logs()
        sent = self.sent()
        sent[1]["catchain_seqno"] = 2
        sent[1]["session_id"] = OTHER
        with self.assertRaisesRegex(RuntimeError, "refusals"):
            judge_forgeries(sent, texts, verdicts, 6)

    def test_an_unobtained_control_fails(self):
        texts, verdicts = self.logs()
        texts["cpp-0"] = texts["cpp-0"].replace(
            "SkipVote{slot=30}", "SkipVote{slot=31}"
        )
        with self.assertRaisesRegex(RuntimeError, "valid control"):
            judge_forgeries(self.sent(), texts, verdicts, 6)

    def test_the_honest_rust_member_refusing_the_control_fails(self):
        texts, _ = self.logs()
        verdicts = rust(1, "on_certificate: REJECTED from source_idx=Some(v001): Bad")
        with self.assertRaisesRegex(RuntimeError, "refused the valid control"):
            judge_forgeries(self.sent()[:1], texts, verdicts, 6)


CHILD_HASH = "0c" * 32


class CertificateFirstJudgeTest(unittest.TestCase):
    def receipt(self):
        return {
            "slot": 24,
            "candidate_hash": HASH,
            "certificate_sent_at_unix_ms": SENT_MS + 1000,
            "catchain_seqno": 2,
            "session_id": OTHER,
        }

    def text(self, candidate=HASH, second=2):
        hash64 = base64.b64encode(bytes.fromhex(candidate)).decode()
        return "\n".join(
            [
                obtained(2, f"NotarizeVote{{id={{24, {hash64}, ?}}}}", "VVV.", second),
                obtained(2, f"FinalizeVote{{id={{24, {hash64}, ?}}}}", "VVV.", second),
                # The same slot of an older session is another block.
                obtained(1, "SkipVote{slot=24}", "VVV.", 0),
            ]
        )

    def honest(self, slot=24, hash_=HASH):
        return (
            f"Session {OTHER[:8]} FINALIZED: slot=s{slot}, hash={hash_[:8]} - recorded"
        )

    def judge(self, text, honest=None, verdicts=""):
        return judge_certificate_first(
            self.receipt(),
            {"cpp-0": text},
            {},
            self.honest() if honest is None else honest,
            verdicts,
        )

    def test_the_early_certificate_resolves_to_its_candidate(self):
        verdict = self.judge(self.text())
        self.assertEqual(verdict["native"]["cpp-0"]["notarization_signers"], [0, 1, 2])
        self.assertEqual(len(verdict["honest_rust_finalized"]), 1)

    def test_a_served_candidate_may_be_finalized_through_its_child(self):
        hash64 = base64.b64encode(bytes.fromhex(HASH)).decode()
        child64 = base64.b64encode(bytes.fromhex(CHILD_HASH)).decode()
        text = "\n".join(
            [
                self.text().split("\n")[0],
                native(
                    2,
                    "Published event tos::validator::consensus::FinalizeBlock@0x1"
                    f"{{candidate=Candidate{{id={{24, {hash64}, ?}}, parent={{23, x, ?}}}}",
                    3,
                    "BusRuntime.h:238",
                ),
                native(
                    2,
                    "Published event tos::validator::consensus::CandidateReceived@0x2"
                    f"{{candidate=Candidate{{id={{25, {child64}, ?}}, parent={{24, {hash64}, ?}}}}",
                    3,
                    "BusRuntime.h:238",
                ),
            ]
        )
        verdict = self.judge(text, self.honest(25, CHILD_HASH))
        self.assertIsNone(verdict["native"]["cpp-0"]["final_certificate_at"])
        self.assertEqual(
            verdict["native"]["cpp-0"]["finalized_block_at"], STAMP.format(3)
        )
        with self.assertRaisesRegex(
            RuntimeError, "did not finalize the early-certified"
        ):
            self.judge(self.text().split("\n")[0])
        with self.assertRaisesRegex(RuntimeError, "Rust member did not finalize"):
            self.judge(text, self.honest(25, BAD))

    def test_another_candidate_or_an_earlier_certificate_fails(self):
        with self.assertRaisesRegex(RuntimeError, "another candidate"):
            self.judge(self.text() + "\n" + self.text(BAD).split("\n")[0])
        with self.assertRaisesRegex(RuntimeError, "early notarization"):
            self.judge(self.text(second=0))

    def test_an_honest_rust_refusal_fails(self):
        refusal = rust(
            2, "on_certificate: REJECTED from source_idx=Some(v001): x", OTHER
        )
        with self.assertRaisesRegex(RuntimeError, "refused the early certificate"):
            self.judge(self.text(), verdicts=refusal)


class LateInvalidJudgeTest(unittest.TestCase):
    def receipt(self):
        return {
            "slot": 12,
            "window": 3,
            "invalid_candidate_hash": BAD,
            "catchain_seqno": 1,
            "session_id": SESSION,
        }

    def text(self, skipped=range(12, 16), rejected=True, received=2):
        bad64 = base64.b64encode(bytes.fromhex(BAD)).decode()
        lines = [obtained(1, f"SkipVote{{slot={s}}}", "VVV.", 3) for s in skipped]
        if received is not None:
            lines.append(
                native(
                    1,
                    "Published event tos::validator::consensus::CandidateReceived@0x1"
                    f"{{candidate=Candidate{{id={{12, {bad64}, ?}}, parent={{11, x, ?}}}}",
                    received,
                    "BusRuntime.h:238",
                )
            )
        if rejected:
            lines.append(
                native(
                    1,
                    f"Candidate {{12, {bad64}, ?}} is rejected: bad gen_utime",
                    2,
                    "consensus.cpp:379",
                )
            )
        return "\n".join(lines)

    def test_the_invalid_block_is_rejected_and_its_window_skipped(self):
        votes = "\n".join(
            [
                rust(3, "broadcast_vote: Skip(SkipVote { slot: s12 })"),
                rust(2, f"candidate_decision_fail: slot=s12, hash={BAD}, reason=bad"),
            ]
        )
        verdict = judge_late_invalid(
            self.receipt(), {"cpp-0": self.text()}, {2: votes}, 4
        )
        native_view = verdict["native"]["cpp-0"]
        self.assertEqual(native_view["skipped_slots"], [12, 13, 14, 15])
        self.assertTrue(native_view["received_before_skip"])
        self.assertEqual(verdict["rust"]["2"]["votes"], ["skip"])
        self.assertEqual(len(verdict["rust"]["2"]["refusals"]), 1)

    def test_a_block_after_the_skip_certificate_may_stay_unvalidated(self):
        verdict = judge_late_invalid(
            self.receipt(), {"cpp-0": self.text(rejected=False, received=4)}, {}, 4
        )
        self.assertFalse(verdict["native"]["cpp-0"]["received_before_skip"])

    def test_no_delivery_no_rejection_a_partial_skip_or_an_honest_vote_fails(self):
        with self.assertRaisesRegex(RuntimeError, "never received"):
            judge_late_invalid(
                self.receipt(), {"cpp-0": self.text(received=None)}, {}, 4
            )
        with self.assertRaisesRegex(RuntimeError, "reject"):
            judge_late_invalid(
                self.receipt(), {"cpp-0": self.text(rejected=False)}, {}, 4
            )
        with self.assertRaisesRegex(RuntimeError, "whole withheld window"):
            judge_late_invalid(
                self.receipt(), {"cpp-0": self.text(range(12, 15))}, {}, 4
            )
        hash_vote = rust(
            3, "broadcast_vote: Notarize(NotarizeVote { slot: s12, block_hash: 0b })"
        )
        with self.assertRaisesRegex(RuntimeError, "honest Rust member voted"):
            judge_late_invalid(
                self.receipt(), {"cpp-0": self.text()}, {2: hash_vote}, 4
            )


class ExitedLeaderTest(unittest.TestCase):
    def rows(self, cc, slots, time="2026-12-19 10:00:05"):
        return [
            {"kind": "skip", "slot": s, "catchain_seqno": cc, "time": time}
            for s in slots
        ]

    def test_whole_windows_are_found_in_each_session_order(self):
        orders = {1: ("s1", [0, 3, 1, 2]), 2: ("s2", [3, 0, 1, 2])}
        rows = (
            self.rows(1, range(4, 8))
            + self.rows(2, range(4))
            + self.rows(2, range(16, 19))
        )
        windows = exited_leader_windows(rows, orders, 3, 4, "2026-12-19 10:00:00")
        self.assertEqual(windows, [(1, 1), (2, 0)])

    def test_skips_before_the_exit_or_of_another_leader_do_not_count(self):
        orders = {1: ("s1", [0, 3, 1, 2])}
        early = self.rows(1, range(4, 8), "2026-12-19 09:59:59")
        other = self.rows(1, range(8, 12))
        self.assertEqual(
            exited_leader_windows(early + other, orders, 3, 4, "2026-12-19 10:00:00"),
            [],
        )


if __name__ == "__main__":
    unittest.main()
