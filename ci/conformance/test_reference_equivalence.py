"""The conformance pin moves only with every changed node path accounted for.

reference-equivalence.json records the previous v17 pin, the active pin and
every path that differs between them. Evidence captured with the previous pin
(fixtures, native snapshots, live mixed runs) is reused only when each changed
path either lies outside the node sources or is listed in `node_changes` with
the reason the evidence still holds or what was re-run. This test ties the
record to the pins, so a later move cannot silently inherit that evidence.

With TOS_REFERENCE set to a TOS checkout that holds both pins, the recorded
paths are also compared with `git diff --name-only previous active`.
"""

import json
import os
import subprocess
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


def unexplained(record):
    """Changed node paths without a recorded reason."""
    reasons = record.get("node_changes", {})
    return [path for path in node_paths(record) if not reasons.get(path, "").strip()]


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

    def test_every_node_change_is_explained(self):
        self.assertTrue(self.record["changed_paths"], "the pins must differ")
        self.assertEqual(
            sorted(self.record["changed_paths"]), self.record["changed_paths"]
        )
        self.assertEqual(unexplained(self.record), [])
        # A reason names only a path that changed and is a node path.
        self.assertEqual(
            sorted(self.record.get("node_changes", {})), node_paths(self.record)
        )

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
                "quic/",
                "catchain/",
                "validator-session/",
                "tdutils/",
                "test/",
                "test/conformance/",
                "",
            ):
                self.assertNotEqual(prefix, node_tree, prefix)

    def test_an_unexplained_node_change_is_refused(self):
        # A node path that no record names, whatever the pins differ in.
        path = "validator/not-in-the-record.cpp"
        self.assertNotIn(path, self.record["changed_paths"])
        changed = dict(self.record)
        changed["changed_paths"] = [*self.record["changed_paths"], path]
        self.assertEqual(unexplained(changed), [path])
        blank = dict(changed)
        blank["node_changes"] = {
            **self.record.get("node_changes", {}),
            path: " ",
        }
        self.assertEqual(unexplained(blank), [path])

    @unittest.skipUnless(os.environ.get("TOS_REFERENCE"), "TOS_REFERENCE not set")
    def test_changed_paths_match_the_reference_history(self):
        diff = subprocess.run(
            [
                "git",
                "-C",
                os.environ["TOS_REFERENCE"],
                "diff",
                "--name-only",
                self.record["previous"],
                self.record["active"],
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.split()
        self.assertEqual(sorted(diff), self.record["changed_paths"])


if __name__ == "__main__":
    unittest.main()
