#!/usr/bin/env python3
"""Check failure_attribution.py against real history: a failing RTOS ledger
test resolves to its introducing pull request and task and to the changed file
its output names; a U0 test reads as U0 and as a known U0 failure; a compiler
error location resolves through blame; and every added source file resolves."""

import importlib.util
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "failure_attribution", HERE / "failure_attribution.py"
)
attribution = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(attribution)

LEDGER_FAILURE = """\
     Running unittests src/lib.rs (target/release/deps/rtos-0123456789abcdef)
test boc_budget_ledger_tests::every_boc_decoder_and_decompressor_is_in_the_budget_ledger ... FAILED

failures:

---- boc_budget_ledger_tests::every_boc_decoder_and_decompressor_is_in_the_budget_ledger stdout ----
docs/boc-decode-budgets.md is out of date
  unlisted decoders: [
    "rtos/src/rpc_server/handlers.rs::estimate_fee",
]

failures:
    boc_budget_ledger_tests::every_boc_decoder_and_decompressor_is_in_the_budget_ledger
"""

U0_FAILURE = """\
     Running unittests src/lib.rs (target/release/deps/common-0123456789abcdef)
test socket_utils::tests::resolves_real_domain_google_com ... FAILED
"""

BUILD_ERROR = """\
error[E0425]: cannot find value `x` in this scope
   --> emulator/src/lib.rs:10:5
"""


class Attribution(unittest.TestCase):
    def test_rtos_ledger_failure_names_its_task_and_the_change(self):
        base = attribution.git("rev-list", "--max-parents=0", "HEAD").split()[0]
        attribution.changed_since = lambda _base: {
            "rtos/src/rpc_server/handlers.rs",
            "README.md",
        }
        (record,) = attribution.attribute_log(LEDGER_FAILURE, base)
        self.assertEqual(record["path"], "rtos/src/tests/test_boc_budget_ledger.rs")
        self.assertEqual(record["origin"], "RTOS")
        self.assertEqual(record["pull_request"], 206)
        self.assertIn("P3-06.02", record["open_items"])
        self.assertEqual(record["implicated"], ["rtos/src/rpc_server/handlers.rs"])
        self.assertEqual(record["group"], "node-integration")
        self.assertFalse(record["u0_known"])

    def test_u0_failure_is_u0_and_known(self):
        (record,) = attribution.attribute_log(U0_FAILURE, None)
        self.assertEqual(record["origin"], "U0")
        self.assertTrue(record["u0_known"])
        self.assertEqual(record["group"], "production-ops")

    def test_build_error_resolves_through_blame(self):
        (record,) = attribution.attribute_log(BUILD_ERROR, None)
        self.assertEqual(record["kind"], "build")
        self.assertEqual(record["path"], "emulator/src/lib.rs")
        self.assertIsNotNone(record["introduced_by"])
        self.assertEqual(record["group"], "vm-exec")

    def test_warnings_are_not_errors(self):
        log = "warning: unused import\n   --> emulator/src/lib.rs:10:5\n"
        self.assertEqual(attribution.attribute_log(log, None), [])

    def test_every_added_source_file_resolves(self):
        report = attribution.coverage()
        self.assertGreater(report["added"], 500)
        self.assertEqual(report["unmapped"], [])

    def test_path_outside_every_group_is_unmapped(self):
        # Red control: a prefix table without `vm/` leaves VM files unmapped.
        groups = [row for row in attribution.responsibility_groups() if row[0] != "vm/"]
        self.assertIsNone(attribution.group_of("vm/src/lib.rs", groups))
        self.assertEqual(
            attribution.group_of("vm/src/lib.rs", attribution.responsibility_groups()),
            "vm-exec",
        )


if __name__ == "__main__":
    unittest.main()
