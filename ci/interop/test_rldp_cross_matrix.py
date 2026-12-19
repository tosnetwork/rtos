"""The RLDP matrix checker must not pass a transfer that breaks its case."""

import unittest

from rldp_cross_matrix import (
    QUERY_TIMEOUT_MS,
    answer_wire_bytes,
    evaluate,
    evaluate_case,
    size_cases,
    timeout_cases,
)


def event(case, index, **fields):
    _, size, limit, delay, _ = case
    base = {
        "event": "rldp_query",
        "case": index,
        "size": size,
        "limit": limit,
        "delay_ms": delay,
        "outcome": "answer",
        "bytes": size,
        "elapsed_ms": delay + 5,
    }
    base.update(fields)
    return base


class RldpCheckerTest(unittest.TestCase):
    def test_answer_envelope_sizes(self):
        # Pinned by the reference runtime boundary vectors.
        self.assertEqual(answer_wire_bytes(0), 40)
        self.assertEqual(answer_wire_bytes(252), 292)
        self.assertEqual(answer_wire_bytes(253), 292)
        self.assertEqual(answer_wire_bytes(254), 296)
        self.assertEqual(answer_wire_bytes(1024), 4 + 32 + 4 + 1024)

    def test_size_cases_cover_both_sides_of_each_limit(self):
        names = {c[0] for c in size_cases()}
        for size in (0, 253, 254, 1024):
            self.assertIn(f"size_{size}_exact", names)
            self.assertIn(f"size_{size}_below", names)

    def test_answer_case(self):
        case = size_cases()[0]
        self.assertTrue(evaluate_case(case, event(case, 0))[0])
        self.assertFalse(evaluate_case(case, event(case, 0, outcome="timeout"))[0])
        self.assertFalse(evaluate_case(case, None)[0])
        big = next(c for c in size_cases() if c[1] == 1 << 20)
        self.assertFalse(evaluate_case(big, event(big, 0, bytes=(1 << 20) - 1))[0])
        self.assertFalse(evaluate_case(big, event(big, 0, outcome="corrupt"))[0])

    def test_result_for_another_case_is_rejected(self):
        first, second = size_cases()[:2]
        self.assertFalse(evaluate_case(second, event(first, 1))[0])

    def test_refusal_case(self):
        case = next(c for c in size_cases() if c[4] == "refusal")
        self.assertTrue(
            evaluate_case(case, event(case, 0, outcome="error", bytes=-1))[0]
        )
        self.assertFalse(evaluate_case(case, event(case, 0))[0])

    def test_deadline_case(self):
        inside, beyond = timeout_cases()
        self.assertTrue(evaluate_case(inside, event(inside, 0, elapsed_ms=7_010))[0])
        self.assertFalse(evaluate_case(inside, event(inside, 0, elapsed_ms=6_000))[0])
        ok = event(
            beyond, 1, outcome="timeout", bytes=-1, elapsed_ms=QUERY_TIMEOUT_MS + 20
        )
        self.assertTrue(evaluate_case(beyond, ok)[0])
        early = dict(ok, elapsed_ms=2_000)
        self.assertFalse(evaluate_case(beyond, early)[0])
        late = dict(ok, elapsed_ms=QUERY_TIMEOUT_MS + 10_000)
        self.assertFalse(evaluate_case(beyond, late)[0])
        self.assertFalse(evaluate_case(beyond, event(beyond, 1))[0])

    def test_evaluate_maps_every_case(self):
        cases = size_cases()
        events = {"C": [event(c, i) for i, c in enumerate(cases)]}
        results = evaluate(cases, events, "C")
        failing = [n for n, r in results.items() if not r["ok"]]
        self.assertEqual(failing, [c[0] for c in cases if c[4] == "refusal"])


if __name__ == "__main__":
    unittest.main()
