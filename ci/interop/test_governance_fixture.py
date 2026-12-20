import struct
import tempfile
import unittest
from pathlib import Path

from governance_fixture import (
    CAPABILITIES_TAG,
    CHANGES,
    FORWARD_PRICES_TAG,
    PROPOSAL_OP,
    PROPOSAL_STORE_SECONDS,
    check_version_reports,
    doubled_forward_prices,
    proposal_body,
    proposal_cell,
    read_address_file,
    report_version_dropped,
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
        self.assertEqual(
            [cs.load_uint(32), cs.load_uint(16), cs.load_uint(16)],
            [98304, 21845, 21845],
        )
        self.assertEqual(
            change, {"lump_price": [100, 200], "bit_price": [655360, 1310720]}
        )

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


def capabilities(tag=CAPABILITIES_TAG, version=17, caps=0x1EE, extra_bit=False):
    builder = (
        begin_cell().store_uint(tag, 8).store_uint(version, 32).store_uint(caps, 64)
    )
    if extra_bit:
        builder = builder.store_bit(0)
    return builder.end_cell()


@unittest.skipIf(begin_cell is None, "pytosiq_core is not importable")
class Capabilities(unittest.TestCase):
    def test_clears_only_report_version_and_keeps_the_version(self):
        value, change = report_version_dropped(capabilities())
        cs = value.begin_parse()
        self.assertEqual(cs.load_uint(8), CAPABILITIES_TAG)
        self.assertEqual(cs.load_uint(32), 17)
        self.assertEqual(cs.load_uint(64), 0x1E6)
        self.assertEqual(cs.remaining_bits, 0)
        self.assertEqual(
            change, {"version": [17, 17], "capabilities": ["0x1ee", "0x1e6"]}
        )

    def test_other_layout_or_trailing_data_is_refused(self):
        for cell in (capabilities(tag=0xC5), capabilities(extra_bit=True)):
            with self.assertRaises(ValueError):
                report_version_dropped(cell)

    def test_a_network_without_version_reports_is_refused(self):
        with self.assertRaises(ValueError):
            report_version_dropped(capabilities(caps=0x1E6))

    def test_the_change_is_a_critical_proposal_for_param_8(self):
        self.assertEqual(CHANGES["capabilities"][0], 8)
        self.assertIs(CHANGES["capabilities"][2], True)
        self.assertEqual(CHANGES["forward-prices"][0], 25)
        self.assertIs(CHANGES["forward-prices"][2], False)
        current = capabilities()
        value, _ = report_version_dropped(current)
        proposal = proposal_cell(8, value, current.hash)
        body = proposal_body(proposal, 9, critical=True).begin_parse()
        self.assertEqual(body.load_uint(32), PROPOSAL_OP)
        self.assertEqual(body.load_uint(64), 9)
        self.assertEqual(body.load_uint(32), PROPOSAL_STORE_SECONDS)
        self.assertEqual(body.load_ref().hash, proposal.hash)
        self.assertEqual(body.load_bit(), 1)


class VersionReports(unittest.TestCase):
    def test_capabilities_switch_stops_version_reports_after_the_key_block(self):
        flags = {10: 1, 11: 1, 12: 0, 13: 0}
        self.assertEqual(
            check_version_reports("capabilities", flags, 12),
            {"carried": [10, 11], "omitted": [12, 13]},
        )
        self.assertEqual(
            check_version_reports("capabilities", flags, 11)["omitted"], [12, 13]
        )

    def test_reports_that_never_stop_or_return_or_stop_late_are_refused(self):
        for flags, observed in (
            ({10: 1, 11: 1}, 11),
            ({10: 0, 11: 0}, 11),
            ({10: 1, 11: 0, 12: 1}, 11),
            ({10: 1, 11: 1, 12: 1, 13: 0}, 11),
        ):
            with self.assertRaises(RuntimeError):
                check_version_reports("capabilities", flags, observed)

    def test_forward_prices_only_records_the_reports(self):
        self.assertEqual(
            check_version_reports("forward-prices", {3: 1, 4: 1}, 3),
            {"carried": [3, 4], "omitted": []},
        )


if __name__ == "__main__":
    unittest.main()
