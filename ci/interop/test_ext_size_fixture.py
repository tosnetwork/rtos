import unittest

from ext_size_fixture import (
    CPP_RESET,
    broadcast_data_size,
    cpp_window,
    parse_sizes,
    rust_window,
)


class ExtSizeFixtureTests(unittest.TestCase):
    def test_broadcast_size_matches_the_simple_broadcast_limit(self):
        # Constructor, 4-byte length and the bag padded to 4 bytes.
        self.assertEqual(broadcast_data_size(4088), 4096)
        self.assertEqual(broadcast_data_size(4089), 4100)
        self.assertEqual(broadcast_data_size(1024), 1032)
        # A short bag uses the 1-byte length.
        self.assertEqual(broadcast_data_size(250), 256)

    def test_sizes_are_bounded(self):
        self.assertEqual(parse_sizes("1024,4088"), [1024, 4088])
        for text in ("100", "70000", "", "1024,x"):
            with self.assertRaises(ValueError):
                parse_sizes(text)

    def test_native_window_counts_pool_entries_and_resets(self):
        text = (
            "[ 4][t 1][..][manager.cpp:615] Checked external message broadcast to 0:ab (prio=0)\n"
            "[ 3][t 2][..][quic-sender.cpp:113] close stream cid=1 sid=4 local_id=a peer_id=b "
            "head=00 due to [Error : 0 : stream size limit exceeded: max=2048 received=2236 "
            "query_size=0 query_magic=00000000]\n"
        )
        self.assertEqual(
            cpp_window(text),
            {
                "pool_accepted_broadcasts": 1,
                "quic_stream_resets": 1,
                "quic_reset_limits": [2048],
                "quic_reset_max_received": 2236,
            },
        )
        self.assertEqual(cpp_window("")["quic_stream_resets"], 0)
        self.assertIsNotNone(
            CPP_RESET.search("stream size limit exceeded: max=5120 received=5124")
        )

    def test_rust_window_matches_the_message_hash(self):
        line = "adding external message 47b1634fb45799d2\n"
        self.assertEqual(rust_window(line, "47b1634fb45799d2"), {"pool_added": True})
        self.assertEqual(rust_window(line, "ec64d8fcfd4dfcea"), {"pool_added": False})


if __name__ == "__main__":
    unittest.main()
