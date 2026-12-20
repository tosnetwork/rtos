"""The conformance pin may move only across commits that leave C++ node sources unchanged.

reference-equivalence.json records the previous v17 pin, the active pin and
every path that differs between them. Evidence captured with the previous pin
(fixtures, native snapshots, live mixed runs) is reused only because every one
of those paths lies outside the node sources; this test ties the record to the
pins so a later bump cannot silently inherit that evidence.
"""

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "interop"))

from cpp_baseline import (  # noqa: E402
    V17_CPP_REVISION,
    V17_CPP_REVISIONS,
    V17_PREVIOUS_CPP_REVISION,
)

RECORD = HERE / "reference-equivalence.json"


def node_paths(record):
    """Changed paths that fall outside every declared non-node prefix."""
    prefixes = tuple(record["non_node_prefixes"])
    return [path for path in record["changed_paths"] if not path.startswith(prefixes)]


class ReferenceEquivalenceTests(unittest.TestCase):
    def setUp(self):
        self.record = json.loads(RECORD.read_text())

    def test_record_names_the_active_and_previous_pins(self):
        pin = (HERE / "VECTOR_REFERENCE").read_text().strip()
        self.assertEqual(self.record["active"], pin)
        self.assertEqual(self.record["active"], V17_CPP_REVISION)
        self.assertEqual(self.record["previous"], V17_PREVIOUS_CPP_REVISION)
        self.assertIn(V17_PREVIOUS_CPP_REVISION, V17_CPP_REVISIONS)
        self.assertNotEqual(self.record["active"], self.record["previous"])

    def test_no_node_source_changed_between_the_pins(self):
        self.assertTrue(self.record["changed_paths"], "the pins must differ")
        self.assertEqual(node_paths(self.record), [])

    def test_prefixes_exclude_node_source_trees(self):
        for prefix in self.record["non_node_prefixes"]:
            self.assertTrue(prefix.endswith("/"), prefix)
            for node_tree in (
                "validator/",
                "validator-engine/",
                "crypto/",
                "tl/",
                "adnl/",
                "overlay/",
                "catchain/",
                "validator-session/",
                "tdutils/",
                "",
            ):
                self.assertNotEqual(prefix, node_tree, prefix)

    def test_a_node_source_change_is_refused(self):
        changed = dict(self.record)
        changed["changed_paths"] = [*self.record["changed_paths"], "validator/manager.cpp"]
        self.assertEqual(node_paths(changed), ["validator/manager.cpp"])


if __name__ == "__main__":
    unittest.main()
