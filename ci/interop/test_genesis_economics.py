import json
import unittest
from pathlib import Path

from mixed_matrix import GENESIS_ECONOMICS, genesis_economics

HERE = Path(__file__).resolve().parent
LOCAL_PROFILES = (
    "testnet-v17-local-network.json",
    "testnet-v17-local-network-governance.json",
)


def profile(name):
    return json.loads((HERE / name).read_text())


class GenesisEconomicsTest(unittest.TestCase):
    def test_existing_profiles_keep_the_local_test_economics(self):
        for name in (
            "testnet-v16.json",
            "testnet-v17-role-matrix.json",
            "testnet-v17-governance.json",
        ):
            self.assertEqual(genesis_economics(profile(name)), {}, name)

    def test_local_network_profiles_select_the_local_network_economics(self):
        for name in LOCAL_PROFILES:
            economics = genesis_economics(profile(name))
            self.assertEqual(economics, GENESIS_ECONOMICS["local-network-v17"])
            self.assertTrue(economics["deployment_fee_schedule"])
            self.assertEqual(economics["validator_election_stage_a_elected_for"], 600)
            self.assertEqual(economics["validator_election_stage_a_start_before"], 300)

    def test_local_network_profiles_pin_the_local_network_genesis_inputs(self):
        voting = []
        for name in LOCAL_PROFILES:
            value = profile(name)
            # The workchain zero state, and so ConfigParam12, depends only on
            # the global ID and the Genesis time.
            self.assertEqual(value["genesis_time"], 1796804463)
            self.assertEqual(value["global_id"], 3)
            self.assertEqual(
                value["auth_network_tag"],
                "69e2fda46c26ee49c2c40b847dc2a18fffdb25c49e9ee4e3796e095bdef2a759",
            )
            self.assertEqual(
                value["expected_workchain_zerostate"]["root_hash"],
                "p/2njH/FB1iJuco6MuY/CLq1wx0dMZ4xgL8G8pRAhyw=",
            )
            voting.append(value["config_voting"])
        self.assertEqual(voting, [False, True])

    def test_unknown_or_mismatched_economics_are_refused(self):
        with self.assertRaisesRegex(RuntimeError, "declared Genesis economics"):
            genesis_economics({"economics": "mainnet"})
        with self.assertRaisesRegex(RuntimeError, "declared Genesis economics"):
            genesis_economics({})
        local = profile(LOCAL_PROFILES[0])
        for key, value in (
            ("global_id", 2),
            ("global_version", 16),
            ("validator_weights", {"0": 1, "1": 1, "2": 1}),
        ):
            with self.assertRaisesRegex(RuntimeError, "four-member global ID 3 v17"):
                genesis_economics({**local, key: value})


if __name__ == "__main__":
    unittest.main()
