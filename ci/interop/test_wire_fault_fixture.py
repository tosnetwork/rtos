"""Wire-fault case: declared plan, sequence layout and per-implementation judging."""

import base64
import copy
import json
import unittest
from pathlib import Path

from adversary_fixture import adversary_plan, native_lines
from role_matrix_fixture import native_certificates, rust_votes
from wire_fault_fixture import (
    CONTROLS,
    EXPECTED,
    WIRE_FAULT_PLAN,
    WIRE_FAULTS,
    interleave,
    judge_wire_faults,
    match_distinct,
    segment,
    wire_fault_plan,
)

PROFILE = json.loads(
    (Path(__file__).with_name("testnet-v17-wire-fault-matrix.json")).read_text()
)
SESSION = "5f" * 32
CC = 3
STAMP = "2026-12-20 10:00:00.000000001"
LIMIT = 8 * 1024 * 1024 + 1024  # 4 MiB block and collated limits


def native(body, source="pool.cpp:1201", cc=CC, actor="SimplexPool"):
    return (
        f"\x1b[1;33m[ 2][t 1][{STAMP}][{source}]"
        f"[!valgroup(-1,8000000000000000).{cc}.{actor}]\t{body}\x1b[0m"
    )


def b64(value):
    return base64.b64encode(bytes.fromhex(value)).decode()


def honest_hash(slot):
    return f"{slot:02x}" * 32


class WireFaultCase(unittest.TestCase):
    def setUp(self):
        self.plan = adversary_plan(PROFILE, 2)
        self.sent = []
        slot = 12
        for index, fault in enumerate(self.plan["wire_faults"]):
            if index and index % 4 == 0:
                slot += 12  # the next own window of member 3
            entry = {
                "slot": slot,
                "fault": fault,
                "control": fault in CONTROLS,
                "honest_candidate_hash": honest_hash(slot),
                "carrier": "fec" if fault.startswith("fec_") else "candidate",
            }
            if entry["carrier"] == "candidate":
                entry["decompression_limit"] = LIMIT
            self.sent.append(entry)
            slot += 1
        self.phase = {
            "receipt": {
                "sequence": 1,
                "session_id": SESSION,
                "catchain_seqno": CC,
                "sent": self.sent,
            },
            "memory_before": {
                str(i): {"VmHWM": 500_000, "VmRSS": 400_000} for i in range(4)
            },
            "memory_after": {
                str(i): {"VmHWM": 520_000, "VmRSS": 410_000} for i in range(4)
            },
        }

    def fec(self, entry):
        return f"{entry['slot']:02x}" * 32, f"{entry['slot'] + 100:02x}" * 32

    def logs(
        self,
        skip=None,
        certify=None,
        unnotarized=None,
        unreceived=None,
        unstored=None,
        receive_actor="PrivateOverlay",
        rust_skip=None,
        repair=None,
        foreign_vote=None,
    ):
        native_segment, native_text, rust_lines, adversary = [], [], [], []
        for entry in self.sent:
            fault, slot = entry["fault"], entry["slot"]
            hash64 = b64(entry["honest_candidate_hash"])
            if entry["carrier"] == "fec":
                broadcast_id, data_hash = self.fec(entry)
                adversary.append(
                    f"ADVERSARY_TEST: sequence=1 slot={slot} fault={fault} sent FEC fault X "
                    f"overlay=ov broadcast_id={broadcast_id} data_hash={data_hash} "
                    f"payload_size=900 declared_data_size=900 part_size=450 seqnos=[0, 1, 2]"
                )
            if entry["control"]:
                if unreceived != fault:
                    native_text.append(
                        native(
                            "Published event tos::validator::consensus::CandidateReceived@0x2"
                            f"{{candidate=Candidate{{id={{{slot}, {hash64}, ?}}, parent={{1, x, ?}}}}",
                            "BusRuntime.h:238",
                            actor=receive_actor,
                        )
                    )
                if unnotarized != fault:
                    native_text.append(
                        native(
                            f"Obtained certificate for NotarizeVote{{id={{{slot}, {hash64}, ?}}}}: VVVV"
                        )
                    )
                if unstored != fault:
                    rust_lines.append(
                        f"Session {SESSION[:8]} EnsureCandidateInfoStored: poll "
                        f"s{slot}:{entry['honest_candidate_hash'][:8]} info=true notar=false"
                    )
                rust_lines.append(
                    f"Session {SESSION} broadcast_vote: Notarize(NotarizeVote {{ slot: s{slot}, h }})"
                )
                continue
            if certify == fault:
                native_text.append(
                    native(
                        "Obtained certificate for NotarizeVote"
                        f"{{id={{{slot}, {b64('ee' * 32)}, ?}}}}: VVV."
                    )
                )
            if repair == fault:
                # The adversary's own honest block of the slot, repaired.
                native_text.append(
                    native(
                        f"Obtained certificate for NotarizeVote{{id={{{slot}, {hash64}, ?}}}}: VVV."
                    )
                )
                rust_lines.append(
                    f"Session {SESSION} broadcast_vote: Notarize(NotarizeVote {{ slot: s{slot}, "
                    f"block_hash: {entry['honest_candidate_hash']} }})"
                )
            if foreign_vote == fault:
                rust_lines.append(
                    f"Session {SESSION} broadcast_vote: Notarize(NotarizeVote {{ slot: s{slot}, "
                    f"block_hash: {'ee' * 32} }})"
                )
            native_text.append(
                native(f"Obtained certificate for SkipVote{{slot={slot}}}: VVV.")
            )
            expected = EXPECTED[fault]
            if expected["native"] is not None and skip != fault:
                prefix = (
                    "Failed to process broadcast (type=1) from peer: [Error : 621 : "
                    if entry["carrier"] == "fec"
                    else "MISBEHAVIOR: Failed to deserialize block candidate broadcast from peer: "
                )
                native_segment.append(
                    f"[ 2][t 3][{STAMP}][x.cpp:1]\t{prefix}{expected['native'][0]}"
                )
            if rust_skip == fault:
                continue
            if entry["carrier"] == "fec":
                broadcast_id, data_hash = self.fec(entry)
                if expected["rust"] == "data hash":
                    rust_lines.append(
                        "Error when processing two-step datagram FEC broadcast in overlay ov: "
                        f"Expected two-step datagram FEC broadcast {b64(data_hash)} data hash, "
                        "but received x"
                    )
                else:
                    rust_lines.append(
                        f"Refused two-step datagram FEC broadcast {b64(broadcast_id)} part 0 from p "
                        f"in overlay ov: {expected['rust']} (data_size=1, part_size=1)"
                    )
            else:
                rust_lines.append(
                    f"SimplexReceiver {SESSION}: failed to extract block info from candidate: "
                    f"x {expected['rust']} y"
                )
        text = "\n".join(native_text)
        segment_ = "\n".join(native_segment)
        return (
            {"cpp-0": segment_, "cpp-1": segment_},
            {"cpp-0": text, "cpp-1": text},
            "\n".join(rust_lines),
            "\n".join(adversary),
        )

    def judge(self, phase=None, **faults):
        segments, texts, rust, adversary = self.logs(**faults)
        return judge_wire_faults(
            phase or self.phase,
            self.plan,
            segments,
            texts,
            rust,
            adversary,
            native_certificates,
            rust_votes,
            native_lines,
        )

    def test_profile_carries_the_declared_case(self):
        self.assertEqual(self.plan, WIRE_FAULT_PLAN)
        changed = copy.deepcopy(PROFILE)
        changed["adversary_matrix"]["wire_faults"] = changed["adversary_matrix"][
            "wire_faults"
        ][1:]
        with self.assertRaises(ValueError):
            adversary_plan(changed, 2)
        with self.assertRaises(ValueError):
            wire_fault_plan({**WIRE_FAULT_PLAN, "memory_growth_floor_mib": 1})

    def test_every_window_opens_with_a_control_and_carries_every_fault(self):
        sequence = WIRE_FAULT_PLAN["wire_faults"]
        for start in range(0, len(sequence), 4):
            self.assertIn(sequence[start], CONTROLS)
            self.assertTrue(
                all(f not in CONTROLS for f in sequence[start + 1 : start + 4])
            )
        self.assertEqual(
            sorted(f for f in sequence if f not in CONTROLS), sorted(WIRE_FAULTS)
        )
        self.assertEqual(
            interleave(["c"], ["a", "b", "d"], 2), ["c", "a", "c", "b", "c", "d"]
        )
        self.assertEqual(set(EXPECTED), set(WIRE_FAULTS))

    def test_refusals_controls_and_memory_pass(self):
        verdict = self.judge()
        self.assertEqual(
            set(verdict["rust"]["refusals"]),
            set(WIRE_FAULTS),
        )
        native = verdict["native"]["cpp-0"]
        self.assertEqual(
            set(native["refusals"]),
            {f for f in WIRE_FAULTS if EXPECTED[f]["native"] is not None},
        )
        self.assertEqual({k.split("@")[0] for k in native["controls"]}, set(CONTROLS))
        self.assertEqual(verdict["memory"]["bomb_bytes"], 64 * LIMIT)

    def test_a_missing_native_refusal_fails(self):
        for fault in ["fec_part_not_smaller_than_data", "lz4_bomb", "uncompressed"]:
            with self.subTest(fault=fault), self.assertRaises(RuntimeError):
                self.judge(skip=fault)

    def test_a_missing_rust_refusal_fails(self):
        for fault in ["fec_corrupt_symbols", "fec_negative_data_size", "boc_v2_bomb"]:
            with self.subTest(fault=fault), self.assertRaises(RuntimeError):
                self.judge(rust_skip=fault)

    def test_a_repaired_honest_block_in_a_defective_slot_passes(self):
        verdict = self.judge(repair="lz4_size_mismatch")
        slot = next(e["slot"] for e in self.sent if e["fault"] == "lz4_size_mismatch")
        self.assertEqual(verdict["native"]["cpp-0"]["repaired_honest_slots"], [slot])

    def test_a_rust_vote_for_another_block_in_a_defective_slot_fails(self):
        with self.assertRaises(RuntimeError):
            self.judge(foreign_vote="lz4_truncated")

    def test_a_certified_defective_slot_fails(self):
        with self.assertRaises(RuntimeError):
            self.judge(certify="fec_data_size_over_limit")

    def test_an_unreceived_control_fails(self):
        with self.assertRaises(RuntimeError):
            self.judge(unreceived="fec_valid")
        # A body that only arrived by repair is not the broadcast received.
        with self.assertRaises(RuntimeError):
            self.judge(receive_actor="BlockSyncOverlay")
        with self.assertRaises(RuntimeError):
            self.judge(unstored="candidate_valid")

    def test_a_refusal_beyond_the_defects_fails(self):
        segments, texts, rust, adversary = self.logs()
        extra = native(
            "MISBEHAVIOR: Failed to deserialize block candidate broadcast from x: "
            "[Error : 0 : decompressed size mismatch]",
            "private-overlay.cpp:290",
            actor="PrivateOverlay",
        )
        for index, args in enumerate(
            (
                ({**segments, "cpp-0": segments["cpp-0"] + "\n" + extra}, rust),
                (
                    segments,
                    rust + "\nSimplexReceiver s: failed to extract block info from "
                    "candidate: Truncated LZ4 literals",
                ),
            )
        ):
            with self.subTest(index), self.assertRaises(RuntimeError):
                judge_wire_faults(
                    self.phase,
                    self.plan,
                    args[0],
                    texts,
                    args[1],
                    adversary,
                    native_certificates,
                    rust_votes,
                    native_lines,
                )

    def test_a_control_skipped_for_lateness_is_recorded(self):
        verdict = self.judge(unnotarized="boc_v2_valid")
        controls = verdict["native"]["cpp-0"]["controls"]
        late = [c for key, c in controls.items() if key.startswith("boc_v2_valid@")]
        self.assertTrue(late)
        self.assertTrue(all(c["notarize_signers"] is None for c in late))

    def test_peak_memory_growth_over_the_bound_fails(self):
        phase = copy.deepcopy(self.phase)
        phase["memory_after"]["0"]["VmHWM"] = 500_000 + 64 * LIMIT // 2 // 1024 + 1
        with self.assertRaises(RuntimeError):
            self.judge(phase)

    def test_a_reordered_sequence_fails(self):
        phase = copy.deepcopy(self.phase)
        sent = phase["receipt"]["sent"]
        sent[1], sent[2] = sent[2], sent[1]
        with self.assertRaises(RuntimeError):
            self.judge(phase)

    def test_refusals_are_matched_one_line_each(self):
        # A larger broadcast may arrive after a later one.
        self.assertEqual(
            match_distinct([("a", ["x"]), ("b", ["y"])], ["y 1", "x 2"]),
            {"a": "x 2", "b": "y 1"},
        )
        # Faults sharing a reason keep the order sent.
        self.assertEqual(
            match_distinct([("a", ["x"]), ("b", ["x"])], ["x 1", "x 2"]),
            {"a": "x 1", "b": "x 2"},
        )
        # Where taking the earliest line strands a later fault, a matching
        # still gives each its own line.
        self.assertEqual(
            match_distinct([("a", ["x", "y"]), ("b", ["y"])], ["y 1", "x 2"]),
            {"a": "x 2", "b": "y 1"},
        )
        with self.assertRaises(LookupError):
            match_distinct([("a", ["x"]), ("b", ["x"])], ["x 1"])

    def test_segment_reads_only_the_window(self):
        path = Path(self.id().replace(".", "-") + ".log")
        directory = Path(__import__("tempfile").mkdtemp())
        path = directory / path
        path.write_bytes(b"before\n\x1b[1mduring\x1b[0m\nafter\n")
        self.assertEqual(segment(path, 7, 22), "during\n")


if __name__ == "__main__":
    unittest.main()
