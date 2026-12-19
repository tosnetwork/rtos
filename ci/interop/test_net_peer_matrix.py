"""The DHT/overlay matrix checker must not pass a run that breaks any rule."""

import copy
import unittest

from net_peer_matrix import evaluate, verdict

IDS = {"C": "C" * 64, "R": "A" * 64, "Ci": "B" * 64, "Ri": "D" * 64}


def probe(t, name, outcome, expect="answer"):
    return {
        "event": "probe",
        "t": t,
        "probe": name,
        "outcome": outcome,
        "expect": expect,
    }


def passing_events():
    events = {}
    for member, other in (("C", "R"), ("R", "C")):
        events[member] = [
            {"event": "dht_address_found", "t": 1.0, "target": IDS[other]},
            {"event": "public_overlay_peer_found", "t": 2.0, "target": IDS[other]},
            probe(3.0, "public_ping", "answer"),
            probe(3.0, "private_member_ping", "answer"),
        ] + [
            probe(4.0 + i, "wrong_overlay_ping", "timeout", "refusal") for i in range(3)
        ]
        events[member].append({"event": "finished", "t": 9.0})
    for intruder in ("Ri", "Ci"):
        events[intruder] = [probe(3.0, "public_ping", "answer")]
        events[intruder] += [
            probe(4.0 + i, "private_nonmember_ping", "error", "refusal")
            for i in range(3)
        ]
        events[intruder].append({"event": "finished", "t": 9.0})
    return events


class MatrixCheckerTest(unittest.TestCase):
    def test_passing_run(self):
        checks = evaluate(passing_events(), IDS)
        self.assertTrue(all(checks.values()), checks)
        self.assertEqual(verdict(checks, None), (True, []))

    def test_answered_intruder_fails(self):
        events = passing_events()
        events["Ri"].append(probe(8.0, "private_nonmember_ping", "answer", "refusal"))
        checks = evaluate(events, IDS)
        self.assertFalse(checks["nonmember_refused/rust->cpp"])
        self.assertTrue(checks["nonmember_refused/cpp->rust"])
        self.assertFalse(verdict(checks, None)[0])

    def test_answered_wrong_overlay_fails(self):
        events = passing_events()
        events["C"].append(probe(8.0, "wrong_overlay_ping", "answer", "refusal"))
        self.assertFalse(evaluate(events, IDS)["wrong_overlay_refused/cpp->rust"])

    def test_refusal_before_control_fails(self):
        events = passing_events()
        events["Ci"].insert(0, probe(0.5, "private_nonmember_ping", "error", "refusal"))
        self.assertFalse(evaluate(events, IDS)["nonmember_refused/cpp->rust"])

    def test_unreachable_intruder_is_not_a_refusal(self):
        events = passing_events()
        events["Ci"][0] = probe(3.0, "public_ping", "timeout")
        checks = evaluate(events, IDS)
        self.assertFalse(checks["intruder_reaches_public/cpp->rust"])
        self.assertFalse(checks["nonmember_refused/cpp->rust"])

    def test_too_few_refusal_attempts_fail(self):
        events = passing_events()
        events["R"] = [
            e
            for e in events["R"]
            if e.get("probe") != "wrong_overlay_ping" or e["t"] < 5.0
        ]
        self.assertFalse(evaluate(events, IDS)["wrong_overlay_refused/rust->cpp"])

    def test_discovery_of_another_identity_fails(self):
        events = passing_events()
        events["R"][0] = dict(events["R"][0], target=IDS["Ci"])
        events["C"][1] = dict(events["C"][1], target=IDS["Ri"])
        checks = evaluate(events, IDS)
        self.assertFalse(checks["dht_address/rust->cpp"])
        self.assertFalse(checks["dht_overlay_nodes/cpp->rust"])

    def test_unanswered_member_fails(self):
        events = passing_events()
        events["R"] = [
            e for e in events["R"] if e.get("probe") != "private_member_ping"
        ]
        self.assertFalse(evaluate(events, IDS)["member_admitted/rust->cpp"])

    def test_missing_finish_fails(self):
        events = passing_events()
        events["Ri"].pop()
        self.assertFalse(evaluate(events, IDS)["finished/Ri"])

    def test_control_needs_exactly_its_rule_to_fail(self):
        events = passing_events()
        self.assertFalse(verdict(evaluate(events, IDS), "admit-intruders")[0])
        for intruder in ("Ri", "Ci"):
            events[intruder].append(
                probe(8.0, "private_nonmember_ping", "answer", "refusal")
            )
        self.assertTrue(verdict(evaluate(events, IDS), "admit-intruders")[0])
        broken = copy.deepcopy(events)
        broken["C"][0] = dict(broken["C"][0], target=IDS["Ri"])
        self.assertFalse(verdict(evaluate(broken, IDS), "admit-intruders")[0])
        only_one = passing_events()
        only_one["Ri"].append(probe(8.0, "private_nonmember_ping", "answer", "refusal"))
        self.assertFalse(verdict(evaluate(only_one, IDS), "admit-intruders")[0])


if __name__ == "__main__":
    unittest.main()
