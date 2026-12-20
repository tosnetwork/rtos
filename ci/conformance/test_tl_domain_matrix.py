#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
"""Checks of the TL domain matrix generator and of the frozen family it feeds."""

import json
import re
import struct
import unittest
from pathlib import Path

import tl_domain_matrix as matrix

REPO = Path(__file__).resolve().parents[2]
FAMILY = (
    REPO
    / "tl/rtos_api/tests/data/conformance/tl/fixtures/constructor-domain-matrix.jsonl"
)
KEYS = REPO / "adnl/tests/data/conformance/net/fixtures/public-key-domain-matrix.jsonl"
LEDGER = Path(matrix.__file__).with_name("tl_domain_gaps.json")

MINI = """
int ? = Int;
vector {t:Type} # [ t ] = Vector t;
int256 8*[ int ] = Int256;
pub.ed25519 key:int256 = PublicKey;
pk.ed25519 key:int256 = PrivateKey;
test.pair a:int
  b:(vector int) = test.Pair;
test.opt flags:# a:flags.0?int b:flags.1?(vector test.pair) = test.Opt;
test.fixed#11223344 a:int = test.Pair;
---functions---
test.get id:int = test.Pair;
"""


class GeneratorTest(unittest.TestCase):
    def setUp(self):
        self.schema = matrix.Schema("tos_api", MINI)

    def test_ids_follow_the_combinator_text(self):
        # pub.ed25519 is 0x4813b4c6 in every TL schema of the node.
        self.assertEqual(self.schema.by_name["pub.ed25519"]["id"], 0x4813B4C6)
        self.assertEqual(self.schema.by_name["test.fixed"]["id"], 0x11223344)
        self.assertNotIn("int256", self.schema.by_name)
        self.assertTrue(self.schema.by_name["test.get"]["function"])

    def test_multiline_and_parenthesized_conditional_fields(self):
        self.assertEqual(
            self.schema.by_name["test.pair"]["fields"],
            [("a", "int"), ("b", "vector int")],
        )
        self.assertEqual(
            self.schema.by_name["test.opt"]["fields"],
            [("flags", "#"), ("a", "flags.0?int"), ("b", "flags.1?vector test.pair")],
        )

    def test_conditional_variants(self):
        absent = matrix.Encoder(self.schema, False).combinator(
            "test.opt", 0, boxed=True
        )
        present = matrix.Encoder(self.schema, True).combinator(
            "test.opt", 0, boxed=True
        )
        self.assertEqual(len(absent), 8)
        self.assertEqual(struct.unpack("<I", present[4:8])[0], 3)
        self.assertGreater(len(present), len(absent))

    def test_every_case_of_a_combinator(self):
        schemas = {"tos_api": self.schema, "lite_api": matrix.Schema("lite_api", MINI)}
        contexts, skipped = matrix.tl_contexts(schemas, {"lite_api/test.opt"})
        self.assertEqual(skipped, [])
        ids = {c["fixture_id"] for c in contexts}
        for suffix in ("", "-as-function", "-in-lite_api", "-truncated", "-trailing"):
            self.assertIn(f"tos_api-object-test.opt-max{suffix}", ids)
        self.assertIn("tos_api-function-test.get-min-as-object", ids)
        self.assertFalse(any(i.startswith("lite_api-object-test.opt") for i in ids))


class FrozenFamilyTest(unittest.TestCase):
    def test_family_and_ledger_cover_the_reference_schemas(self):
        ledger = json.loads(LEDGER.read_text())
        covered = set()
        for line in FAMILY.read_text().splitlines():
            fixture = json.loads(line)
            meta = fixture["metadata"]
            self.assertEqual(meta["reference_commit"], ledger["reference_commit"])
            m = re.fullmatch(
                r"(tos_api|lite_api)-(object|function)-(.+)-(min|max)",
                meta["fixture_id"],
            )
            if m:
                self.assertEqual(
                    fixture["effects"]["outcome"], "accepted", meta["fixture_id"]
                )
                covered.add(f"{m.group(1)}/{m.group(3)}")
        gaps = set(ledger["gaps"])
        self.assertFalse(covered & gaps)
        for schema, total in ledger["reference_combinators"].items():
            mine = {c for c in covered | gaps if c.startswith(f"{schema}/")}
            self.assertEqual(len(mine), total, schema)

    def test_key_family_binds_every_key_constructor(self):
        kinds = set()
        for line in KEYS.read_text().splitlines():
            fixture = json.loads(line)
            effects = fixture["effects"]
            if effects["outcome"] in ("public_key", "private_key"):
                kinds.add((effects["outcome"], effects["key_type"]))
        for kind in ("ed25519", "aes", "overlay", "unenc"):
            self.assertIn(("public_key", kind), kinds)
            self.assertIn(("private_key", kind), kinds)


if __name__ == "__main__":
    unittest.main()
