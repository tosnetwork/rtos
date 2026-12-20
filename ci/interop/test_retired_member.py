"""Retired member after rotation: session selection, per-member judging, receipt."""

import base64
import copy
import json
import time
import unittest
from pathlib import Path

from retired_member_fixture import (
    RETIRED_PLAN,
    RetiredVerdictError,
    judge,
    key_forms,
    select_sessions,
)
from scenario_retired import RETIRED, check_retired_result, retired_arguments
from scenarios import validate

NEW = "5f" * 32
OLD = "3c" * 32
CC = 1
RAW = bytes(range(32))
LOCAL_KEY = base64.b64encode(RAW).decode()
OTHER_KEY = base64.b64encode(bytes(32)).decode()
HASH = "07" * 32
STAMP = "2026-12-20 10:00:{:02}.000000001"
SENT_MS = int(time.mktime(time.strptime("2026-12-20 10:00:00", "%Y-%m-%d %H:%M:%S")) * 1000)


def native(body, second, cc=CC, source="pool.cpp:466"):
    return (
        f"\x1b[1;33m[ 2][t 1][{STAMP.format(second)}][{source}]"
        f"[!valgroup(-1,8000000000000000).{cc}.SimplexPool]\t{body}\x1b[0m"
    )


def rust(_second, body):
    # The rotation fixture's Rust log has no timestamps.
    return body


def sent(sequence, case, vote, second, hash_=HASH):
    return {
        "sequence": sequence,
        "case": case,
        "vote": vote,
        "message": "vote" if case.endswith("_vote") else "certificate",
        "slot": 40,
        "candidate_hash": None if vote == "skip" else hash_,
        "claimed_weight": 0 if case.endswith("_vote") else 51,
        "valid_distinct_weight": 0 if case.endswith("_vote") else 34,
        "quorum_weight": 46,
        "sent_at_unix_ms": SENT_MS + second * 1000,
    }


CHOSEN = {
    "new_session_id": NEW,
    "new_catchain_seqno": CC,
    "observer_local_key": LOCAL_KEY,
    "old_session_id": OLD,
    "old_catchain_seqno": 0,
}


def refusing_logs(second, vote, source=RAW.hex().upper()):
    if vote:
        native_line = native(f"Dropping vote from non-validator {source}", second + 1)
        rust_line = rust(
            second + 1,
            f"WARN SimplexReceiver {NEW}: dropping vote from non-validator transport {LOCAL_KEY}",
        )
    else:
        native_line = native(
            f"Dropping bad certificate from {source} : Invalid signature", second + 1
        )
        rust_line = rust(
            second + 1,
            f"WARN Session {NEW} on_certificate: REJECTED from source_idx=None: "
            "Invalid vote signature for validator 0",
        )
    return native_line, rust_line


class SessionSelection(unittest.TestCase):
    def test_newest_observer_and_the_validator_session_before_it(self):
        text = "\n".join(
            [
                f"SESSION_LIFECYCLE: created shard=-1:8000000000000000 cc_seqno=0 session_id={OLD} consensus=simplex local_id=x",
                f"SESSION_LIFECYCLE: create_observer shard=-1:8000000000000000 cc_seqno=1 session_id={NEW} local_key={LOCAL_KEY}",
                f"SESSION_LIFECYCLE: created shard=-1:8000000000000000 cc_seqno=1 session_id={NEW} consensus=simplex local_id=y",
                f"SESSION_LIFECYCLE: created shard=0:8000000000000000 cc_seqno=5 session_id={'aa' * 32} consensus=simplex local_id=z",
            ]
        )
        chosen = select_sessions(text)
        self.assertEqual(chosen, CHOSEN)
        self.assertIsNone(select_sessions(text.splitlines()[0]))
        with self.assertRaises(RuntimeError):
            select_sessions(text.splitlines()[1])

    def test_transport_spellings(self):
        self.assertEqual(
            key_forms(LOCAL_KEY), {LOCAL_KEY, RAW.hex(), RAW.hex().upper()}
        )
        with self.assertRaises(RuntimeError):
            key_forms(base64.b64encode(b"short").decode())


class Judging(unittest.TestCase):
    def setUp(self):
        self.receipts = [
            sent(1, "old_key_vote", "finalize", 0),
            sent(2, "claimed_member_certificate", "notarize", 10),
        ]
        vote_native, vote_rust = refusing_logs(0, True)
        cert_native, cert_rust = refusing_logs(10, False)
        self.native = "\n".join([vote_native, cert_native])
        # The Rust log text written while each case was the latest one sent.
        self.windows = [vote_rust, cert_rust]

    def run_judge(self, native=None, windows=None, extra=""):
        native = self.native if native is None else native
        windows = self.windows if windows is None else windows
        rust = "\n".join([*windows, extra])
        return judge(
            self.receipts,
            CHOSEN,
            {"cpp-0": native, "cpp-4": native},
            {"rust-2": rust, "rust-5": rust},
            {"rust-2": windows, "rust-5": windows},
            7,
        )

    def test_every_member_refuses_every_case_once(self):
        verdicts = self.run_judge()
        self.assertEqual(
            [v["case"] for v in verdicts], ["old_key_vote", "claimed_member_certificate"]
        )
        for verdict in verdicts:
            self.assertEqual(set(verdict["native"]), {"cpp-0", "cpp-4"})
            self.assertEqual(set(verdict["rust"]), {"rust-2", "rust-5"})
            for entry in [*verdict["native"].values(), *verdict["rust"].values()]:
                self.assertEqual(len(entry["refusals"]), 1)

    def test_a_missing_or_repeated_refusal_fails(self):
        native = self.native.splitlines()
        with self.assertRaisesRegex(RetiredVerdictError, "cpp-0 logged 0 refusals"):
            self.run_judge(native=native[0])
        with self.assertRaisesRegex(RetiredVerdictError, "rust-2 logged 0 refusals"):
            self.run_judge(windows=[self.windows[0], ""])
        doubled = [self.windows[0], self.windows[1] + "\n" + self.windows[1]]
        with self.assertRaisesRegex(RetiredVerdictError, "rust-5 logged 2 refusals"):
            self.run_judge(windows=doubled)
        # A refusal in the wrong case's window does not count for its case.
        swapped = [self.windows[0] + "\n" + self.windows[1], ""]
        with self.assertRaisesRegex(RetiredVerdictError, "logged 0 refusals"):
            self.run_judge(windows=swapped)

    def test_every_failure_is_reported_together(self):
        with self.assertRaises(RetiredVerdictError) as raised:
            self.run_judge(native="", windows=["", ""])
        self.assertEqual(len(raised.exception.problems), 8)
        self.assertEqual(len(raised.exception.verdicts), 2)

    def test_a_refusal_outside_the_window_or_session_does_not_count(self):
        late = native("Dropping vote from non-validator " + RAW.hex().upper(), 8)
        with self.assertRaisesRegex(RetiredVerdictError, "logged 0 refusals"):
            self.run_judge(native="\n".join([late, self.native.splitlines()[1]]))
        other = self.native.replace(".1.SimplexPool", ".0.SimplexPool")
        with self.assertRaisesRegex(RetiredVerdictError, "logged 0 refusals"):
            self.run_judge(native=other)
        foreign = [window.replace(NEW, "6f" * 32) for window in self.windows]
        with self.assertRaisesRegex(RetiredVerdictError, "logged 0 refusals"):
            self.run_judge(windows=foreign)

    def test_a_refusal_of_another_sender_does_not_count(self):
        other = [self.windows[0].replace(LOCAL_KEY, OTHER_KEY), self.windows[1]]
        with self.assertRaisesRegex(RetiredVerdictError, "another source"):
            self.run_judge(windows=other)
        with self.assertRaisesRegex(RetiredVerdictError, "another source"):
            self.run_judge(native=self.native.replace(RAW.hex().upper(), bytes(32).hex()))

    def test_an_accepted_forged_certificate_fails(self):
        # Red control: a node that counted the claimed-member certificate.
        accepted = native(
            f"Obtained certificate for NotarizeVote{{id={{40, {base64.b64encode(bytes.fromhex(HASH)).decode()}, x}}}}: VVV.",
            12,
            source="pool.cpp:1201",
        )
        with self.assertRaisesRegex(RetiredVerdictError, "forged candidate"):
            self.run_judge(native="\n".join([self.native, accepted]))

    def test_a_second_certificate_in_an_attacked_slot_fails(self):
        first = native(
            f"Obtained certificate for FinalizeVote{{id={{40, {base64.b64encode(bytes([1] * 32)).decode()}, x}}}}: VVV.",
            12,
            source="pool.cpp:1201",
        )
        second = first.replace(
            base64.b64encode(bytes([1] * 32)).decode(),
            base64.b64encode(bytes([2] * 32)).decode(),
        )
        verdicts = self.run_judge(native="\n".join([self.native, first]))
        self.assertEqual(len(verdicts[0]["native"]["cpp-0"]["slot_certificates"]), 1)
        with self.assertRaisesRegex(RetiredVerdictError, "two candidates"):
            self.run_judge(native="\n".join([self.native, first, second]))

    def test_a_rust_member_acting_on_a_forged_candidate_fails(self):
        acted = f"Session {NEW} notarized candidate {HASH}"
        with self.assertRaisesRegex(RetiredVerdictError, "acted on a forged candidate"):
            self.run_judge(extra=acted)

    def test_the_message_kind_must_match_the_case(self):
        self.receipts[0]["message"] = "certificate"
        with self.assertRaisesRegex(RuntimeError, "wrong message kind"):
            self.run_judge()


def passing_receipt():
    verdict = lambda case, vote: {
        "case": case,
        "vote": vote,
        "native": {"cpp-0": {"refusals": ["x"]}, "cpp-4": {"refusals": ["x"]}},
        "rust": {"rust-2": {"refusals": ["x"]}, "rust-5": {"refusals": ["x"]}},
    }
    return {
        "phase": "refused",
        "retired_member": 3,
        "successor_members": [0, 2, 4, 5],
        "all_refused_by_native_and_rust": True,
        "forged_certificates_obtained": 0,
        "new_group_finality_continued": True,
        "same_processes": True,
        "manual_database_repair": False,
        "plan": copy.deepcopy(RETIRED_PLAN),
        "verdicts": [verdict(c, v) for c, v in RETIRED_PLAN["cases"]],
        "sessions": CHOSEN,
        "after_signers": ["a"],
        "after_gen_utime": 1,
    }


class ScenarioReceipt(unittest.TestCase):
    def test_the_declared_receipt_passes(self):
        check_retired_result(passing_receipt())
        self.assertEqual(
            retired_arguments("rotation-retired-member"), ["--retired-member-adversary"]
        )

    def test_any_weakened_receipt_fails(self):
        for key, value in [
            ("phase", "judging"),
            ("all_refused_by_native_and_rust", False),
            ("forged_certificates_obtained", 1),
            ("new_group_finality_continued", False),
            ("after_signers", []),
        ]:
            receipt = passing_receipt()
            receipt[key] = value
            with self.assertRaises(ValueError, msg=key):
                check_retired_result(receipt)
        receipt = passing_receipt()
        receipt["verdicts"][3]["rust"]["rust-5"]["refusals"] = []
        with self.assertRaises(ValueError):
            check_retired_result(receipt)
        receipt = passing_receipt()
        del receipt["verdicts"][0]["native"]["cpp-4"]
        with self.assertRaises(ValueError):
            check_retired_result(receipt)
        receipt = passing_receipt()
        receipt["sessions"] = {**CHOSEN, "old_session_id": NEW}
        with self.assertRaises(ValueError):
            check_retired_result(receipt)
        receipt = passing_receipt()
        receipt["plan"]["cases"] = [c for c in RETIRED_PLAN["cases"] if c[0] != "old_session_quorum"]
        receipt["verdicts"] = receipt["verdicts"][:-1]
        with self.assertRaises(ValueError):
            check_retired_result(receipt)
        with self.assertRaises(TypeError):
            check_retired_result(None)

    def test_the_catalog_runs_it_as_a_rotation_scenario(self):
        catalog = json.loads(
            Path(__file__).with_name("scenario_catalog.json").read_text()
        )
        by_id = validate(catalog, Path(__file__).parent)
        entry = by_id["rotation-retired-member"]
        self.assertEqual(entry["execution"], "rotation_v1")
        self.assertEqual(entry["driver"], "rotation_fixture.py")
        self.assertEqual(set(RETIRED), {"rotation-retired-member"})
        # Every declared case is in the plan, and the spacing outlasts the
        # five-second bad-signature ban of both implementations.
        self.assertGreater(RETIRED_PLAN["spacing_seconds"], 5)


if __name__ == "__main__":
    unittest.main()
