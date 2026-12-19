import struct
import tempfile
import unittest
from pathlib import Path

from governance_fixture import (
    FORWARD_PRICES_TAG,
    PROPOSAL_OP,
    PROPOSAL_STORE_SECONDS,
    doubled_forward_prices,
    proposal_body,
    proposal_cell,
    read_address_file,
)

try:
    from pytosiq_core import begin_cell
except ImportError:
    begin_cell = None


def prices(tag=FORWARD_PRICES_TAG, lump=100, bit=655360):
    return (
        begin_cell()
        .store_uint(tag, 8)
        .store_uint(lump, 64)
        .store_uint(bit, 64)
        .store_uint(65536000, 64)
        .store_uint(98304, 32)
        .store_uint(21845, 16)
        .store_uint(21845, 16)
        .end_cell()
    )


class AddressFile(unittest.TestCase):
    def test_reads_workchain_and_account(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "config-master.addr"
            path.write_bytes(b"\x55" * 32 + struct.pack(">i", -1))
            self.assertEqual(read_address_file(path), (-1, b"\x55" * 32))

    def test_wrong_length_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "config-master.addr"
            path.write_bytes(b"\x55" * 32)
            with self.assertRaises(ValueError):
                read_address_file(path)


@unittest.skipIf(begin_cell is None, "pytosiq_core is not importable")
class ForwardPrices(unittest.TestCase):
    def test_doubles_lump_and_bit_prices_only(self):
        value, change = doubled_forward_prices(prices())
        cs = value.begin_parse()
        self.assertEqual(cs.load_uint(8), FORWARD_PRICES_TAG)
        self.assertEqual([cs.load_uint(64) for _ in range(3)], [200, 1310720, 65536000])
        self.assertEqual([cs.load_uint(32), cs.load_uint(16), cs.load_uint(16)], [98304, 21845, 21845])
        self.assertEqual(change, {"lump_price": [100, 200], "bit_price": [655360, 1310720]})

    def test_other_layout_is_refused(self):
        with self.assertRaises(ValueError):
            doubled_forward_prices(prices(tag=0xEB))

    def test_zero_or_overflowing_price_is_refused(self):
        for lump, bit in ((0, 1), (1, 0), (1 << 62, 1), (1, (1 << 64) - 1)):
            with self.assertRaises(ValueError):
                doubled_forward_prices(prices(lump=lump, bit=bit))

    def test_proposal_names_param_value_and_current_hash(self):
        current = prices()
        value, _ = doubled_forward_prices(current)
        proposal = proposal_cell(25, value, current.hash)
        cs = proposal.begin_parse()
        self.assertEqual(cs.load_uint(8), 0xF3)
        self.assertEqual(cs.load_int(32), 25)
        self.assertEqual(cs.load_maybe_ref().hash, value.hash)
        self.assertEqual(cs.load_bit(), 1)
        self.assertEqual(cs.load_bytes(32), current.hash)
        body = proposal_body(proposal, 7).begin_parse()
        self.assertEqual(body.load_uint(32), PROPOSAL_OP)
        self.assertEqual(body.load_uint(64), 7)
        self.assertEqual(body.load_uint(32), PROPOSAL_STORE_SECONDS)
        self.assertEqual(body.load_ref().hash, proposal.hash)
        self.assertEqual(body.load_bit(), 0)


if __name__ == "__main__":
    unittest.main()
