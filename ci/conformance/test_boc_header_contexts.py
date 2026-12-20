#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
"""Checks that the frozen boc-header-boundaries family is the generator's."""

import base64
import json
import unittest
from pathlib import Path

import boc_header_contexts as generator

REPO = Path(__file__).resolve().parents[2]
FAMILY = (
    REPO
    / "executor/src/tests/data/conformance/codec/fixtures/boc-header-boundaries.jsonl"
)


class FamilyTest(unittest.TestCase):
    def test_family_holds_exactly_the_generated_contexts(self):
        rows = [json.loads(line) for line in FAMILY.read_text().splitlines()]
        frozen = {row["metadata"]["fixture_id"]: row["context"] for row in rows}
        generated = {row["fixture_id"]: row["context"] for row in generator.contexts()}
        self.assertEqual(frozen, generated)

    def test_canonical_bag_is_accepted_and_the_crc_is_castagnoli(self):
        rows = {
            json.loads(line)["metadata"]["fixture_id"]: json.loads(line)
            for line in FAMILY.read_text().splitlines()
        }
        self.assertEqual(rows["canonical"]["effects"]["outcome"], "accepted")
        self.assertEqual(
            generator.crc32c(b"123456789"), (0xE3069283).to_bytes(4, "little")
        )
        bag = base64.b64decode(generator.bag(generator.standard()))
        self.assertEqual(bag[:4], generator.MAGIC)


if __name__ == "__main__":
    unittest.main()
