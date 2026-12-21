"""Leader-window performance: plan, log parsing, slot metrics and D10 comparisons."""

import base64
import copy
import json
import tempfile
import unittest
from pathlib import Path

from leader_window_perf import (
    PERFORMANCE_PLAN,
    STOP_CEILING,
    LogTail,
    collation_groups,
    compare_groups,
    exec_compare,
    member_id,
    merged_metrics,
    native_candidates,
    native_collations,
    performance_plan,
    process_member,
    restart_verdict,
    rust_collations,
    session_orders_from_checks,
    signed_after,
    slot_metrics,
    slot_table,
    stamp_seconds,
)
from role_matrix_fixture import native_certificates

PROFILE = json.loads(
    Path(__file__).with_name("testnet-v17-role-matrix-perf.json").read_text()
)
ROLE = json.loads(Path(__file__).with_name("testnet-v17-role-matrix.json").read_text())
HASH = base64.b64encode(bytes([7]) * 32).decode()
ORDER = [2, 0, 3, 1]


def stamp(seconds):
    whole = int(seconds)
    return f"2026-12-19 10:00:{whole:02d}.{round((seconds - whole) * 1e9):09d}"


def cert(cc, kind, slot, bitmap, at):
    body = f"SkipVote{{slot={slot}}}" if kind == "skip" else (
        f"{kind}Vote{{id={{{slot}, {HASH}, ?}}}}"
    )
    return (
        f"\x1b[1;36m[ 3][t 2][{stamp(at)}][pool.cpp:1201][!valgroup(-1,8000000000000000).{cc}.SimplexPool]"
        f"\tObtained certificate for {body}: {bitmap}\x1b[0m"
    )


def received(cc, slot, leader, seqno, at):
    return (
        f"[ 3][t 2][{stamp(at)}][BusRuntime.h:238][!valgroup(-1,8000000000000000).{cc}.PrivateOverlay]\t"
        f"Published event tos::validator::consensus::CandidateReceived@0x786c6f854d90"
        f"{{candidate=Candidate{{id={{{slot}, {HASH}, ?}}, parent=consensus genesis, leader=validator {leader}, "
        f"block=BlockCandidate{{id=(-1,8000000000000000,{seqno}):09:70, block_size=7855}}}} on bus"
    )


def collator(seqno, event, at):
    text = (
        "Collator for shard (-1,8000000000000000) started"
        if event == "start"
        else "sending new BlockCandidate to Promise"
    )
    return f"[ 2][t 2][{stamp(at)}][collator.cpp:170][!collate(-1,8000000000000000):{seqno}]\t{text}"


class PlanTests(unittest.TestCase):
    def test_declared_plan(self):
        self.assertEqual(performance_plan(PROFILE, 2), PERFORMANCE_PLAN)
        self.assertEqual(performance_plan(PROFILE, 4), PERFORMANCE_PLAN)
        self.assertIsNone(performance_plan(ROLE, 2))

    def test_same_genesis_as_role_matrix(self):
        for key in ["expected_zerostate", "expected_workchain_zerostate", "validator_weights",
                    "validator_consensus_algorithms", "consensus", "genesis_time"]:
            self.assertEqual(PROFILE[key], ROLE[key])

    def test_refuses_other_shapes(self):
        for count in (0, 1, 3):
            with self.assertRaises(ValueError):
                performance_plan(PROFILE, count)
        changed = copy.deepcopy(PROFILE)
        changed["performance_window"]["restart_pairs"] = 2
        with self.assertRaises(ValueError):
            performance_plan(changed, 2)
        faulted = copy.deepcopy(PROFILE)
        faulted["role_matrix"] = ROLE["role_matrix"]
        with self.assertRaises(ValueError):
            performance_plan(faulted, 2)


class ParsingTests(unittest.TestCase):
    def test_candidates_and_collations(self):
        text = "\n".join([received(3, 8, 2, 41, 1.5), collator(42, "start", 2.0),
                          collator(42, "done", 2.025), collator(43, "done", 2.5)])
        rows = native_candidates(text)
        self.assertEqual(
            [(r["catchain_seqno"], r["slot"], r["leader_index"], r["seqno"]) for r in rows],
            [(3, 8, 2, 41)],
        )
        self.assertAlmostEqual(rows[0]["time"], stamp_seconds(stamp(1.5)))
        durations = native_collations(text)
        self.assertEqual([d["seqno"] for d in durations], [42])
        self.assertAlmostEqual(durations[0]["ms"], 25.0, places=3)

    def test_rust_collations_keep_masterchain_only(self):
        text = (
            "-1:8000000000000000, 7: ASYNC COLLATED SIZE: 7855 ESTIMATEED SIZE: 8940 GAS: 25189 "
            "TIME: 13ms GAS_RATE: 1937 TRANS: 12ms ID: (-1:8000000000000000, 7, rh 09, fh 70)\n"
            "0:8000000000000000, 7: ASYNC COLLATED SIZE: 1791 ESTIMATEED SIZE: 3104 GAS: 62 "
            "TIME: 99ms GAS_RATE: 62 TRANS: 0ms ID: (0:8000000000000000, 7, rh 36, fh 5b)\n"
            "-1:8000000000000000, 8: COLLATION FAILED: TIME: 5ms do_collate attempt 0: x\n"
        )
        self.assertEqual(rust_collations(text), [{"seqno": 7, "ms": 13.0}])

    def test_rust_collations_keep_microseconds(self):
        text = (
            "-1:8000000000000000, 9: ASYNC COLLATED SIZE: 7855 ESTIMATEED SIZE: 8940 GAS: 25189 "
            "TIME: 4.087ms GAS_RATE: 6297 TRANS: 3ms ID: (-1:8000000000000000, 9, rh 09, fh 70)\n"
            "-1:8000000000000000, 10: ASYNC COLLATED SIZE: 7855 ESTIMATEED SIZE: 8940 GAS: 25189 "
            "TIME: 0.912ms GAS_RATE: 25189 TRANS: 0ms ID: (-1:8000000000000000, 10, rh 0a, fh 71)\n"
        )
        self.assertEqual(
            rust_collations(text), [{"seqno": 9, "ms": 4.087}, {"seqno": 10, "ms": 0.912}]
        )

    def test_session_orders(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "checked.json"
            path.write_text(json.dumps({
                "gen_catchain_seqno": 3,
                "verified_final_certificates": [
                    {"session_validators": [{"validator_id": member_id(i), "weight": 1} for i in ORDER]}
                ],
            }))
            self.assertEqual(session_orders_from_checks([path], 4), {3: ORDER})
            path.write_text(json.dumps({
                "gen_catchain_seqno": 3,
                "verified_final_certificates": [
                    {"session_validators": [{"validator_id": member_id(i), "weight": 1} for i in [0, 0, 1, 2]]}
                ],
            }))
            with self.assertRaises(RuntimeError):
                session_orders_from_checks([path], 4)


def view(rows):
    """Slots 0..15 of one session: windows led by members 2, 0, 3, 1 in turn."""
    certificates = native_certificates("\n".join(rows) + "\n")
    candidates = native_candidates("\n".join(rows) + "\n")
    return slot_table(certificates, candidates, {3: ORDER}, 4, 2, 0, 10 ** 12)


class MetricTests(unittest.TestCase):
    def test_leader_language_intervals_and_skips(self):
        lines = []
        t = 0.0
        for slot in range(16):
            leader = ORDER[slot // 4 % 4]
            lines.append(received(3, slot, leader, slot + 1, t + 0.1))
            if slot in (12, 13):  # member 1 (native) leads slots 12..15
                lines.append(cert(3, "skip", slot, "VVV.", t + 0.3))
            else:
                lines.append(cert(3, "Notarize", slot, "VVVV", t + 0.2))
                # Rust-led slots (members 2, 3) finalize 0.5 s apart, native-led 0.4 s.
                t += 0.5 if leader >= 2 else 0.4
                lines.append(cert(3, "Finalize", slot, "VVVV", t))
        table = view(lines)
        self.assertEqual([r["leader"] for r in table[:5]], [2, 2, 2, 2, 0])
        metrics = slot_metrics(table)
        self.assertEqual(metrics["rust"]["slots"], 8)
        self.assertEqual(metrics["cpp"]["slots"], 8)
        self.assertEqual(metrics["cpp"]["skipped"], 2)
        self.assertEqual(metrics["rust"]["skipped"], 0)
        rust = metrics["rust"]["finalize_interval_s"]
        cpp = metrics["cpp"]["finalize_interval_s"]
        self.assertEqual(len(rust), 7)  # the first slot has no predecessor
        self.assertTrue(all(abs(x - 0.5) < 1e-6 for x in rust))
        self.assertTrue(all(abs(x - 0.4) < 1e-6 for x in cpp))
        self.assertTrue(metrics["rust"]["notarize_after_candidate_s"])
        groups = compare_groups([table], table[0]["finalize"], table[-1]["finalize"] + 1e-6, groups=1)
        self.assertAlmostEqual(groups[0]["finalize_median_ratio"], 1.25, places=3)
        self.assertTrue(groups[0]["finalize_exceeds"])
        self.assertLess(groups[0]["skip_points"], 0)
        self.assertFalse(groups[0]["skip_exceeds"])

    def test_views_pool_without_cross_view_intervals(self):
        # Two native views of the same slots, 0.4 s apart, the second view
        # 1 ms later: every interval stays within one view.
        first = [cert(3, "Finalize", slot, "VVVV", 1 + slot * 0.4) for slot in range(16)]
        second = [cert(3, "Finalize", slot, "VVVV", 1.001 + slot * 0.4) for slot in range(16)]
        views = [view(first), view(second)]
        pooled = merged_metrics(views, 0, 10 ** 12)
        # Slot 0 (Rust-led) has no predecessor in either view.
        for lang, intervals in (("cpp", 16), ("rust", 14)):
            self.assertEqual(pooled[lang]["slots"], 16)
            self.assertEqual(pooled[lang]["finalize_interval_s"]["count"], intervals)
            self.assertAlmostEqual(pooled[lang]["finalize_interval_s"]["median"], 0.4, places=3)

    def test_skip_rate_threshold_is_two_points(self):
        lines = []
        for slot in range(16):
            at = 1 + slot * 0.4
            if slot == 0:  # one of eight Rust-led slots skipped: 12.5 points above native
                lines.append(cert(3, "skip", slot, "VVV.", at))
            else:
                lines.append(cert(3, "Finalize", slot, "VVVV", at))
        groups = compare_groups([view(lines)], 0, 10 ** 12, groups=1)
        self.assertAlmostEqual(groups[0]["skip_points"], 0.125)
        self.assertTrue(groups[0]["skip_exceeds"])

    def test_execution_comparison(self):
        verdict = exec_compare([10.0] * 20, [12.0] * 19 + [30.0])
        self.assertAlmostEqual(verdict["median_ratio"], 1.2)
        self.assertFalse(verdict["exceeds"])
        verdict = exec_compare([10.0] * 20, [13.0] * 20)
        self.assertTrue(verdict["exceeds"])
        self.assertIsNone(exec_compare([], [1.0]))
        groups = collation_groups(
            [{"seqno": s, "ms": 10.0} for s in range(0, 30, 2)],
            [{"seqno": s, "ms": 16.0} for s in range(1, 30, 2)],
        )
        self.assertEqual(len(groups), 3)
        self.assertTrue(all(g["exceeds"] for g in groups))


class RestartTests(unittest.TestCase):
    def test_signed_after_requires_new_slot_and_signature(self):
        rows = native_certificates("\n".join([
            cert(3, "Notarize", 5, "VVVV", 2.0),   # slot not past the floor
            cert(3, "Notarize", 6, "VV.V", 3.0),   # member 1 sits at position 3: signed
            cert(3, "Notarize", 7, "VVV.", 4.0),
        ]) + "\n")
        hit = signed_after(rows, {3: ORDER}, 1, {3: 5}, stamp_seconds(stamp(1.0)))
        self.assertEqual(hit["slot"], 6)
        self.assertIsNone(signed_after(rows, {3: ORDER}, 1, {3: 6}, stamp_seconds(stamp(1.0))))
        self.assertIsNone(signed_after(rows, {}, 1, {}, 0))

    def test_verdict(self):
        receipt = {"restarts": [
            {"language": "cpp", "recovery_s": 10.0},
            {"language": "rust", "recovery_s": 19.0},
            {"language": "cpp", "recovery_s": 12.0},
            {"language": "rust", "recovery_s": 21.0},
        ]}
        verdict = restart_verdict(receipt)
        self.assertAlmostEqual(verdict["median_ratio"], 20.0 / 11.0, places=3)
        self.assertFalse(verdict["exceeds"])
        receipt["restarts"].append({"language": "rust", "recovery_s": 125.0})
        self.assertTrue(restart_verdict(receipt)["exceeds"])
        receipt["restarts"][-1]["recovery_s"] = None
        self.assertTrue(restart_verdict(receipt)["exceeds"])

    def test_verdict_counts_rust_stops_over_the_ceiling(self):
        receipt = {"restarts": [
            {"language": "cpp", "recovery_s": 10.0, "stop_seconds": 0.05},
            {"language": "rust", "recovery_s": 12.0, "stop_seconds": 0.4},
            {"language": "rust", "recovery_s": 12.0, "stop_seconds": STOP_CEILING},
        ]}
        verdict = restart_verdict(receipt)
        self.assertEqual(verdict["slow_rust_stops"], 0)
        self.assertEqual(verdict["stop_seconds"]["rust"]["max"], STOP_CEILING)
        self.assertEqual(verdict["stop_seconds"]["cpp"]["count"], 1)
        self.assertFalse(verdict["exceeds"])
        # One stop that ran into a runtime shutdown bound.
        receipt["restarts"].append({"language": "rust", "recovery_s": 12.0, "stop_seconds": 6.2})
        verdict = restart_verdict(receipt)
        self.assertEqual(verdict["slow_rust_stops"], 1)
        self.assertTrue(verdict["exceeds"])
        # A slow reference stop is reported, never counted against the node.
        receipt["restarts"][-1]["language"] = "cpp"
        self.assertEqual(restart_verdict(receipt)["slow_rust_stops"], 0)

    def test_log_tail_reads_only_complete_new_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "log"
            first = cert(3, "Notarize", 5, "VVVV", 2.0)
            path.write_text(first + "\n" + first[:20])
            tail = LogTail(path)
            self.assertEqual([r["slot"] for r in tail.read()], [5])
            with path.open("a") as stream:
                stream.write(first[20:].replace("{5,", "{6,") + "\n")
            self.assertEqual([r["slot"] for r in tail.read()], [6])
            self.assertEqual(tail.read(), [])


class ProcessTests(unittest.TestCase):
    def test_process_member(self):
        run = Path("/tmp/run-a")
        self.assertEqual(process_member(["/x/rtos", "--configs", "/tmp/run-a/rust-3"], run), 3)
        self.assertEqual(process_member(
            ["/x/validator-engine/validator-engine", "--local-config",
             "/tmp/run-a/network/node2/config.json"], run), 1)
        self.assertIsNone(process_member(
            ["/x/dht-server", "--local-config", "/tmp/run-a/network/node0/config.json"], run))
        self.assertIsNone(process_member(["/x/rtos", "--configs", "/tmp/run-b/rust-3"], run))

    def test_state_ttl_reaches_both_implementations_only_when_given(self):
        from types import SimpleNamespace

        from mixed_matrix import state_ttl_args

        self.assertEqual(state_ttl_args(SimpleNamespace(state_ttl=None)), [])
        self.assertEqual(state_ttl_args(SimpleNamespace()), [])
        self.assertEqual(
            state_ttl_args(SimpleNamespace(state_ttl=600)), ["--state-ttl", "600"]
        )


if __name__ == "__main__":
    unittest.main()
