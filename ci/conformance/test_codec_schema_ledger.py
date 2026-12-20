#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
"""Checks of the codec-schema-mutations ledger and of the family it reads."""

import json
import tempfile
import unittest
from pathlib import Path

import codec_schema_ledger as ledger

REPO = Path(__file__).resolve().parents[2]
FAMILY = (
    REPO
    / "executor/src/tests/data/conformance/codec/fixtures/codec-schema-mutations.jsonl"
)
LEDGER = Path(ledger.__file__).with_name("codec-schema-ledger.json")


class LedgerTest(unittest.TestCase):
    def test_committed_ledger_matches_the_family(self):
        built = json.dumps(ledger.ledger(FAMILY), indent=1, sort_keys=True) + "\n"
        self.assertEqual(LEDGER.read_text(), built)

    def test_every_type_has_its_canonical_samples_accepted(self):
        result = ledger.ledger(FAMILY)
        for name, mutations in result["types"].items():
            self.assertEqual(
                set(mutations["canonical"]["verdicts"]), {"accepted"}, name
            )
            self.assertEqual(
                set(mutations["extra-root"]["verdicts"]), {"rejected:roots"}, name
            )

    def test_an_unjudged_leniency_fails(self):
        key = ("Message", "trailing-bit")
        saved = ledger.JUDGEMENTS.pop(key)
        try:
            with self.assertRaises(SystemExit):
                ledger.ledger(FAMILY)
        finally:
            ledger.JUDGEMENTS[key] = saved

    def test_a_stale_judgement_fails(self):
        key = ("Coins", "trailing-bit")
        ledger.JUDGEMENTS[key] = "not a leniency"
        try:
            with self.assertRaises(SystemExit):
                ledger.ledger(FAMILY)
        finally:
            del ledger.JUDGEMENTS[key]

    def test_another_family_is_refused(self):
        row = json.loads(FAMILY.read_text().splitlines()[0])
        row["metadata"]["family"] = "codec-corpus"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "codec-schema-mutations.jsonl"
            path.write_text(json.dumps(row) + "\n")
            with self.assertRaises(SystemExit):
                ledger.ledger(path)


if __name__ == "__main__":
    unittest.main()
