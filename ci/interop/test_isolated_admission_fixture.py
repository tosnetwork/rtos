import json
import unittest
from pathlib import Path

from isolated_admission_fixture import (
    ISOLATED_ADMISSION_PLAN,
    final_signers,
    isolated_admission_plan,
    judge_held_out,
    member_id,
    refusal_lines,
)

PROFILE = json.loads(
    Path(__file__).with_name("testnet-v17-isolated-admission.json").read_text()
)
ROLE_MATRIX = json.loads(
    Path(__file__).with_name("testnet-v17-role-matrix.json").read_text()
)
WEIGHTS = {0: 20, 1: 30, 2: 25, 3: 15}
MEMBER_OF = {member_id(i): i for i in range(4)}


def checked(signers, seqno=10, utime=100, weights=None):
    weights = weights or WEIGHTS
    return {
        "block": {"seqno": seqno},
        "gen_utime": utime,
        "gen_catchain_seqno": 2,
        "verified_final_certificates": [
            {
                "session_id": "c2Vzc2lvbg==",
                "slot": 7,
                "validator_ids": [member_id(i) for i in signers],
                "verified_weight": sum(weights[i] for i in signers),
                "session_validators": [
                    {"validator_id": member_id(i), "weight": w}
                    for i, w in WEIGHTS.items()
                ],
            }
        ],
    }


class PlanTests(unittest.TestCase):
    def test_profile_is_the_role_matrix_genesis_with_only_the_case_swapped(self):
        self.assertEqual(isolated_admission_plan(PROFILE, 2), ISOLATED_ADMISSION_PLAN)
        base = {k: v for k, v in ROLE_MATRIX.items() if k != "role_matrix"}
        case = {k: v for k, v in PROFILE.items() if k != "isolated_admission"}
        self.assertEqual(base, case)
        self.assertIsNone(isolated_admission_plan(ROLE_MATRIX, 2))

    def test_plan_is_frozen_and_separate(self):
        changed = json.loads(json.dumps(PROFILE))
        changed["isolated_admission"]["observe_seconds"] = 1
        with self.assertRaises(ValueError):
            isolated_admission_plan(changed, 2)
        shared = json.loads(json.dumps(PROFILE))
        shared["role_matrix"] = ROLE_MATRIX["role_matrix"]
        with self.assertRaises(ValueError):
            isolated_admission_plan(shared, 2)
        with self.assertRaises(ValueError):
            isolated_admission_plan(PROFILE, 1)
        native = json.loads(json.dumps(PROFILE))
        native["isolated_admission"]["member"] = 1
        with self.assertRaises(ValueError):
            isolated_admission_plan(native, 2)


class SignerTests(unittest.TestCase):
    def test_signers_are_verified_identities_forming_a_quorum(self):
        rows = final_signers(checked([0, 1, 2]), MEMBER_OF, 60)
        self.assertEqual(rows[0]["signers"], [0, 1, 2])
        self.assertEqual(rows[0]["verified_weight"], 75)
        for bad in [
            checked([0, 1, 1]),
            checked([0, 3]),
            {**checked([0, 1, 2]), "verified_final_certificates": []},
        ]:
            with self.assertRaises(RuntimeError):
                final_signers(bad, MEMBER_OF, 60)
        outsider = checked([0, 1, 2])
        outsider["verified_final_certificates"][0]["validator_ids"][0] = "b3V0"
        outsider["verified_final_certificates"][0]["session_validators"].append(
            {"validator_id": "b3V0", "weight": 20}
        )
        with self.assertRaises(RuntimeError):
            final_signers(outsider, MEMBER_OF, 60)
        misweighted = checked([0, 1, 2])
        misweighted["verified_final_certificates"][0]["verified_weight"] = 90
        with self.assertRaises(RuntimeError):
            final_signers(misweighted, MEMBER_OF, 60)

    def test_held_out_requires_fresh_heads_without_the_member(self):
        rows = [
            final_signers(checked([0, 1, 2], seqno=s, utime=100 + s), MEMBER_OF, 60)[0]
            for s in range(1, 5)
        ]
        self.assertEqual(len(judge_held_out(rows, 3, 101, 3)), 3)
        with self.assertRaises(RuntimeError):
            judge_held_out(rows, 3, 102, 3)
        signed = rows + [
            final_signers(checked([0, 1, 3], seqno=9, utime=200), MEMBER_OF, 60)[0]
        ]
        with self.assertRaises(RuntimeError):
            judge_held_out(signed, 3, 101, 3)
        # A head the member signed before the window is not a violation.
        early = [final_signers(checked([1, 2, 3], seqno=0, utime=50), MEMBER_OF, 60)[0]]
        self.assertEqual(len(judge_held_out(early + rows, 3, 101, 3)), 3)

    def test_refusal_lines_match_the_session_factory(self):
        source = (
            Path(__file__).parents[2] / "rtos/src/validator/consensus.rs"
        ).read_text()
        self.assertIn("refusing to choose between them", source)
        text = "x\nAn isolated signing profile is configured for a session custody signs; refusing to choose between them\n"
        self.assertEqual(len(refusal_lines(text)), 1)
        self.assertEqual(refusal_lines("ok\n"), [])


if __name__ == "__main__":
    unittest.main()
