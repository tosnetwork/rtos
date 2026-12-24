# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
"""Two isolated HTTP peers exercise the real local operator comparison."""

import json
import socket
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import StringIO
from pathlib import Path

from operator_readonly import compact, main, rpc_result

VECTOR_DIR = (
    Path(__file__).resolve().parents[2] / "rtos/src/rpc_server/tests/block-production"
)
WIRE = (VECTOR_DIR / "new-member-without-row.result.json").read_bytes()
BLOCK = json.loads(WIRE)["block"]
SEQNO = BLOCK["seqno"]
DATE = "2026-12-24 18:49:50 +0800"


def envelope(raw):
    return b'{"jsonrpc":"2.0","id":1,"result":' + raw + b"}"


def replies(client, commit):
    version = {
        "client": client,
        "commit": commit,
        "commit_date": DATE,
        "rpc_api": 1,
        "role": "node",
    }
    ready = {
        "ready": True,
        "sync_lag_seconds": 0,
        "node_time": 12,
        "last_block_utime": 13,
        "last_block": BLOCK,
    }
    return {
        "healthcheck": b"OK",
        "livez": b"OK",
        "readyz": compact(ready),
        "getVersion": envelope(compact(version)),
        "lookupBlock": envelope(compact(BLOCK)),
        "getBlockProduction": envelope(WIRE),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self, name):
        body = self.server.replies[name]
        self.send_response(self.server.status.get(name, 200))
        self.send_header(
            "Content-Type",
            "text/plain" if name in ("livez", "healthcheck") else "application/json",
        )
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.calls.append(self.path)
        self.respond(self.path[1:])

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.calls.append((self.path, request))
        self.respond(request["method"])


class OperatorTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cpp, self.rust = [
            self.node(client, key * 40) for client, key in (("tos", "a"), ("rtos", "b"))
        ]
        self.args = [
            "--cpp",
            self.cpp.url,
            "--cpp-commit",
            "a" * 40,
            "--cpp-date",
            DATE,
            "--rust",
            self.rust.url,
            "--rust-commit",
            "b" * 40,
            "--rust-date",
            DATE,
            "--seqno",
            str(SEQNO),
        ]

    def node(self, client, commit):
        server = HTTPServer(("127.0.0.1", 0), Handler)
        server.url = f"http://127.0.0.1:{server.server_port}"
        server.replies = replies(client, commit)
        server.status = {}
        server.calls = []
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        return server

    def compare(self, label):
        out = self.root / label
        with redirect_stdout(StringIO()):
            main([*self.args, "--out", str(out)])
        return out

    def reject(self, label, reason):
        with self.assertRaisesRegex(ValueError, reason):
            self.compare(label)
        self.assertFalse((self.root / label / "summary.json").exists())

    def test_raw_wire_and_fixed_height(self):
        # Envelopes may differ, including the position of result.
        self.rust.replies["getBlockProduction"] = (
            b' { "result" : ' + WIRE + b', "jsonrpc":"2.0", "id":1 }'
        )
        out = self.compare("good")
        report = json.loads((out / "summary.json").read_text())
        self.assertEqual(report["block"], BLOCK)
        self.assertEqual(report["recorded"], 2)
        for side, node in (("cpp", self.cpp), ("rust", self.rust)):
            self.assertEqual(
                (out / side / "getBlockProduction.result.json").read_bytes(), WIRE
            )
            self.assertEqual(
                node.calls[-1],
                (
                    "/jsonRPC",
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "getBlockProduction",
                        "params": {"seqno": SEQNO},
                    },
                ),
            )
        self.assertIn("/livez", self.rust.calls)
        self.assertNotIn("/livez", self.cpp.calls)
        self.rust.replies["getBlockProduction"] = envelope(
            WIRE.replace(b'"stats":', b'"stats": ')
        )
        self.reject("whitespace", "result bytes differ")
        self.assertTrue(
            (self.root / "whitespace/rust/getBlockProduction.body").is_file()
        )

    def test_build_role_api_and_order(self):
        version = json.loads(self.rust.replies["getVersion"])["result"]
        for key, value in (
            ("client", "tos"),
            ("commit", "a" * 40),
            ("commit_date", None),
            ("rpc_api", True),
            ("rpc_api", None),
            ("role", "gateway"),
        ):
            self.rust.replies["getVersion"] = envelope(compact({**version, key: value}))
            self.reject(key + str(value), "wrong version")
        self.rust.replies["getVersion"] = envelope(
            compact(dict(reversed(version.items())))
        )
        self.reject("order", "wrong version")

    def test_missing_build_fields_must_be_declared(self):
        version = json.loads(self.cpp.replies["getVersion"])["result"]
        version["commit"] = None
        self.cpp.replies["getVersion"] = envelope(compact(version))
        self.reject("missing-commit", "wrong version")
        self.args[self.args.index("--cpp-commit") + 1] = "null"
        self.compare("declared-null")

    def test_reject_nonlocal_and_repeated_urls_before_connecting(self):
        pos = self.args.index("--rust") + 1
        self.args[pos] = "https://example.invalid"
        self.reject("nonlocal", "expected http")
        self.args[pos] = self.cpp.url + "/jsonRPC"
        self.reject("same", "distinct")
        self.assertEqual(self.cpp.calls, [])

    def test_health_and_missing_server(self):
        self.rust.status["readyz"] = 503
        self.reject("unavailable", "HTTP 503")
        self.rust.status.clear()
        for name, body in (
            ("readyz", b'{"ready":true}'),
            ("healthcheck", b""),
            ("livez", b"alive"),
        ):
            prior = self.rust.replies[name]
            self.rust.replies[name] = body
            self.reject(name, "node_time|failed")
            self.rust.replies[name] = prior
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            self.args[self.args.index("--rust") + 1] = (
                f"http://127.0.0.1:{unused.getsockname()[1]}"
            )
            self.reject("down", "rust/healthcheck")

    def test_matching_other_block_and_inconsistent_readiness(self):
        wrong = {**BLOCK, "file_hash": BLOCK["root_hash"]}
        self.rust.replies["lookupBlock"] = envelope(compact(wrong))
        self.reject("fork", "head changed identity")
        ready = json.loads(self.rust.replies["readyz"])
        ready["last_block"] = wrong
        self.rust.replies["readyz"] = compact(ready)
        self.reject("different", "identities disagree")
        ready["sync_lag_seconds"] = 2
        self.rust.replies["readyz"] = compact(ready)
        self.reject("stale", "inconsistent or stale")

    def test_no_genesis_or_fallback(self):
        self.args[-1] = "0"
        self.reject("zero", "positive")
        self.args[-1] = str(SEQNO + 1)
        self.reject("ahead", "not available")
        self.args[-1] = str(SEQNO - 1)
        self.reject("other", "another height")
        self.assertFalse(
            any("getBlockProduction" in str(call) for call in self.cpp.calls)
        )

    def test_recorded_and_missing_stats_are_distinct(self):
        data = json.loads(WIRE)
        counter = {"total": "0", "last_updated": 0}
        data["validators"][1]["stats"] = {"mc_blocks": counter, "shard_blocks": counter}
        self.rust.replies["getBlockProduction"] = envelope(compact(data))
        self.reject("imputed", "result bytes differ")
        row = data["validators"][0]
        for count in (21, 22):
            data["validators"] = [
                {**row, "validator_id": f"{n:064x}"} for n in range(1, count + 1)
            ]
            for server in (self.cpp, self.rust):
                server.replies["getBlockProduction"] = envelope(compact(data))
            if count == 21:
                self.compare("ceiling")
            else:
                self.reject("too-many", "oversized validator list")

    def test_both_servers_must_have_data(self):
        cases = [
            (
                "rpc-error",
                b'{"jsonrpc":"2.0","id":1,"error":{"code":-32004}}',
                "RPC failed",
            ),
            (
                "extra-key",
                envelope(
                    WIRE.replace(b'"validators":[', b'"validators":[],"unused":[')
                ),
                "ordered block block_utime validators",
            ),
            (
                "integer",
                envelope(WIRE.replace(b'"weight":"1"', b'"weight":1')),
                "unsigned decimal string",
            ),
            (
                "other-block",
                envelope(
                    WIRE.replace(
                        BLOCK["file_hash"].encode(), BLOCK["root_hash"].encode()
                    )
                ),
                "wrong production block",
            ),
        ]
        for label, body, reason in cases:
            with self.subTest(label):
                for server in (self.cpp, self.rust):
                    server.replies["getBlockProduction"] = body
                self.reject(label, reason)
        data = json.loads(WIRE)
        for row in data["validators"]:
            row["stats"] = None
        for server in (self.cpp, self.rust):
            server.replies["getBlockProduction"] = envelope(compact(data))
        self.reject("null", "no recorded counters")
        data["validators"] = []
        for server in (self.cpp, self.rust):
            server.replies["getBlockProduction"] = envelope(compact(data))
        self.reject("empty", "validator list")

    def test_json_decoder_does_not_trust_nested_or_duplicate_results(self):
        for body in (
            b'{"id":1,"jsonrpc":"2.0","error":{"result":{}}}',
            b'{"id":1,"jsonrpc":"2.0","result":{},"result":{}}',
            envelope(b'{"a":1,"a":2}'),
            envelope(b"NaN"),
            envelope(b"{}") + b"{}",
        ):
            with self.assertRaises(ValueError):
                rpc_result(body)


if __name__ == "__main__":
    unittest.main()
