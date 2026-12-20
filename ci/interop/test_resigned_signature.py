import base64
import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

import resigned_signature as rs
from adversary_fixture import capture_directory, newest_session, prepare_control

SESSION = "ab" * 32
MC = "[!valgroup(-1,8000000000000000).3.SimplexPool]"
WC = "[!valgroup(0,8000000000000000).3.SimplexPool]"


def vote_receipt(**changes):
    original, fresh = "11" * 40 + "22", "11" * 40 + "33"
    receipt = {
        "action": "resigned_vote",
        "sequence": 4,
        "session_id": SESSION,
        "workchain": -1,
        "catchain_seqno": 3,
        "local_index": 3,
        "vote": "notarize",
        "slot": 17,
        "original_signature": original,
        "resigned_signature": fresh,
        "signature_bytes": 41,
        "differing_signature_bytes": 1,
        "both_signatures_verify": True,
        "original_payload_sha256": "a" * 64,
        "resigned_payload_sha256": "b" * 64,
        "unsigned_vote_sha256": "c" * 64,
    }
    receipt.update(changes)
    return receipt


def certificate_receipt(**changes):
    first = [{"index": 1, "signature": "aa" * 4}, {"index": 2, "signature": "bb" * 4}]
    second = [{"index": 1, "signature": "ab" * 4}, {"index": 2, "signature": "bc" * 4}]
    receipt = {
        "action": "resigned_certificate",
        "sequence": 5,
        "session_id": SESSION,
        "workchain": -1,
        "catchain_seqno": 3,
        "local_index": 3,
        "vote": "skip",
        "slot": 30,
        "signers": [1, 2],
        "first": {"entries": first, "payload_sha256": "d" * 64},
        "second": {"entries": second, "payload_sha256": "e" * 64},
        "differing_signature_bytes": [4, 4],
    }
    receipt.update(changes)
    return receipt


def native(tag, body, stamp="2026-12-20 10:00:00.000001"):
    return f"\x1b[1;36m[ 3][t 1][{stamp}][pool.cpp:1201]{tag}\t{body}\x1b[0m\n"


def tl_bytes(data):
    head = (
        bytes([len(data)])
        if len(data) < 254
        else b"\xfe" + len(data).to_bytes(3, "little")
    )
    body = head + data
    return body + b"\0" * (-len(body) % 4)


def carrier(ids, session=SESSION, slot=9, boxed=False):
    data = struct.pack("<IIiiI", rs.SIGNATURE_SET, rs.BOOL_TRUE, 3, 7, len(ids))
    for validator in ids:
        if boxed:
            data += struct.pack("<I", rs.PQ_BLOCK_SIGNATURE)
        data += (
            bytes.fromhex(validator) + struct.pack("<i", 1) + tl_bytes(b"\x05" * 300)
        )
    data += bytes.fromhex(session) + struct.pack("<i", slot) + b"\x01\x02\x03\x04"
    return base64.b64encode(data).decode()


MEMBERS = [
    hashlib.sha256(f"n6-validator-id-{i}".encode()).hexdigest() for i in range(4)
]


class ReceiptTests(unittest.TestCase):
    def test_vote_receipt_is_one_event_under_fresh_bytes(self):
        checked = rs.check_vote_receipt(vote_receipt())
        self.assertEqual(checked["differing_signature_bytes"], 1)
        for change in [
            {"resigned_signature": "11" * 40 + "22"},
            {"differing_signature_bytes": 2},
            {"both_signatures_verify": False},
            {"resigned_payload_sha256": "a" * 64},
            {"signature_bytes": 40},
            {"action": "resigned_certificate"},
        ]:
            with self.assertRaises(ValueError, msg=change):
                rs.check_vote_receipt(vote_receipt(**change))

    def test_certificate_receipt_differs_in_every_signature_only(self):
        self.assertEqual(
            rs.check_certificate_receipt(certificate_receipt())["signers"], [1, 2]
        )
        same = certificate_receipt()
        same["second"]["entries"][1]["signature"] = "bb" * 4
        moved = certificate_receipt()
        moved["second"]["entries"][1]["index"] = 3
        repeated = certificate_receipt(signers=[1, 1])
        repeated["first"]["entries"][1]["index"] = 1
        repeated["second"]["entries"][1]["index"] = 1
        for bad in [
            same,
            moved,
            repeated,
            certificate_receipt(differing_signature_bytes=[4, 3]),
        ]:
            with self.assertRaises(ValueError):
                rs.check_certificate_receipt(bad)


class VoteJudgeTests(unittest.TestCase):
    def test_clean_windows_pass_and_any_report_fails(self):
        cert = native(MC, "Obtained certificate for SkipVote{slot=17}: VVV.")
        verdict = rs.judge_vote(vote_receipt(), {"cpp-0": cert}, {"rust-2": "quiet\n"})
        self.assertEqual(verdict["native"]["cpp-0"]["certificates_for_event"], [])
        for text in [
            native(
                "[!valgroup(-1,8000000000000000).3.MisbehaviorReporter]",
                "MISBEHAVIOR DETECTED kind=x",
            ),
            native(MC, "Dropping bad vote from v3 : bad"),
            native(MC, "Dropping message from temporarily banned misbehaving abc"),
        ]:
            with self.assertRaises(RuntimeError, msg=text):
                rs.judge_vote(vote_receipt(), {"cpp-0": text}, {"rust-2": ""})
        for text in [
            f"Session {SESSION} on_vote: MISBEHAVIOR from source_idx=3: conflicting",
            f"SimplexReceiver {SESSION}: MISBEHAVIOR: Dropping invalid vote from validator 3",
            f"Session {SESSION} on_vote: FSM rejected vote from source_idx=3: x",
        ]:
            with self.assertRaises(RuntimeError, msg=text):
                rs.judge_vote(vote_receipt(), {"cpp-0": ""}, {"rust-2": text})

    def test_a_second_certificate_for_the_event_fails(self):
        once = native(
            MC, "Obtained certificate for NotarizeVote{id={17, q83vAQ==, x}}: VVVV"
        )
        verdict = rs.judge_vote(vote_receipt(), {"cpp-0": once}, {})
        self.assertEqual(len(verdict["native"]["cpp-0"]["certificates_for_event"]), 1)
        with self.assertRaises(RuntimeError):
            rs.judge_vote(vote_receipt(), {"cpp-0": once + once}, {})
        # Another session or chain is not this event.
        other = once.replace("(-1,", "(0,")
        self.assertEqual(
            rs.judge_vote(vote_receipt(), {"cpp-0": once + other}, {})["native"][
                "cpp-0"
            ]["certificates_for_event"][0]["workchain"],
            -1,
        )


class CertificateJudgeTests(unittest.TestCase):
    RUST = (
        f"2026 Session {SESSION} on_certificate: source_idx=Some(v003) kind=skip slot=s30 hash=- sigs=2\n"
        f"2026 Session {SESSION} on_certificate: stored SkipCert slot=s30 (2 sigs)\n"
        f"2026 Session {SESSION} on_certificate: source_idx=Some(v003) kind=skip slot=s30 hash=- sigs=2\n"
    )

    def test_obtained_once_and_stored_once(self):
        cert = native(MC, "Obtained certificate for SkipVote{slot=30}: VVV.")
        verdict = rs.judge_certificate(
            certificate_receipt(), {"cpp-0": cert}, self.RUST
        )
        self.assertEqual(verdict["rust"]["received_copies"], 2)

    def test_double_obtain_refusal_or_double_store_fails(self):
        cert = native(MC, "Obtained certificate for SkipVote{slot=30}: VVV.")
        cases = [
            ({"cpp-0": cert + cert}, self.RUST),
            ({"cpp-0": ""}, self.RUST),
            (
                {"cpp-0": cert + native(MC, "Dropping bad certificate from x : y")},
                self.RUST,
            ),
            (
                {"cpp-0": cert},
                self.RUST
                + f"Session {SESSION} on_certificate: stored SkipCert slot=s30 (2 sigs)\n",
            ),
            (
                {"cpp-0": cert},
                self.RUST
                + f"Session {SESSION} on_certificate: REJECTED from source_idx=Some(v003): x\n",
            ),
            ({"cpp-0": cert}, ""),
        ]
        for natives, rust in cases:
            with self.assertRaises(RuntimeError):
                rs.judge_certificate(certificate_receipt(), natives, rust)

    def test_workchain_tags_are_kept_apart(self):
        receipt = certificate_receipt(workchain=0)
        mc = native(MC, "Obtained certificate for SkipVote{slot=30}: VVV.")
        wc = native(WC, "Obtained certificate for SkipVote{slot=30}: VVV.")
        rs.judge_certificate(receipt, {"cpp-0": mc + wc}, self.RUST)
        with self.assertRaises(RuntimeError):
            rs.judge_certificate(receipt, {"cpp-0": mc}, self.RUST)


class CanonicalTests(unittest.TestCase):
    def test_masterchain_entries_name_each_signer_once(self):
        self.assertEqual(
            rs.canonical_masterchain([{"seqno": 1, "signers": [0, 1, 3]}])[
                "certificates"
            ],
            1,
        )
        with self.assertRaises(RuntimeError):
            rs.canonical_masterchain([{"seqno": 2, "signers": [0, 1, 1]}])

    def test_signature_set_decodes_bare_and_boxed_entries(self):
        for boxed in (False, True):
            decoded = rs.signature_set(carrier(MEMBERS[:3], boxed=boxed))
            self.assertEqual(
                [e["validator_id"] for e in decoded["entries"]], MEMBERS[:3]
            )
            self.assertEqual(
                (decoded["session_id"], decoded["slot"], decoded["final"]),
                (SESSION, 9, True),
            )
            self.assertEqual(decoded["entries"][0]["signature_bytes"], 300)
        with self.assertRaises(ValueError):
            rs.signature_set(base64.b64encode(b"\0" * 32).decode())

    def test_workchain_carriers_are_canonical_committee_sets(self):
        row = lambda ids, session=SESSION: {
            "signature_set": carrier(ids, session),
            "session": session,
            "is_final": True,
            "block": {"id": {"seqno": 5}},
        }
        result = rs.canonical_workchain(
            [row(MEMBERS[1:])], MEMBERS, [vote_receipt(workchain=0, slot=9)]
        )
        self.assertEqual(result["carriers"][0]["signers"], [1, 2, 3])
        self.assertEqual(len(result["carriers_for_resigned_events"]), 1)
        for bad in [
            [row([MEMBERS[1], MEMBERS[1], MEMBERS[2]])],
            [row([MEMBERS[1], "00" * 32])],
            [{**row(MEMBERS[1:]), "session": "cd" * 32}],
            [],
        ]:
            with self.assertRaises(RuntimeError):
                rs.canonical_workchain(bad, MEMBERS, [])


class FixtureHookTests(unittest.TestCase):
    def test_only_the_honest_member_gets_an_idle_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            honest = prepare_control(root, 2)
            adversary = prepare_control(root, 3)
            self.assertEqual(
                honest["RTOS_TEST_PUBLICATION_CAPTURE"],
                str(capture_directory(root).resolve()),
            )
            self.assertNotIn("RTOS_TEST_PUBLICATION_CAPTURE", adversary)
            self.assertFalse((capture_directory(root) / "selector").exists())

    def test_newest_workchain_session(self):
        line = "SESSION_LIFECYCLE: created shard={}:8000000000000000 cc_seqno={} session_id={} consensus=simplex"
        text = "\n".join(
            [
                line.format(0, 4, "aa" * 32),
                line.format(-1, 9, "bb" * 32),
                line.format(0, 6, "cc" * 32),
            ]
        )
        self.assertEqual(
            newest_session(text, 0), {"session_id": "cc" * 32, "catchain_seqno": 6}
        )
        self.assertEqual(newest_session(text, -1)["catchain_seqno"], 9)
        self.assertIsNone(newest_session("", 0))


if __name__ == "__main__":
    unittest.main()
