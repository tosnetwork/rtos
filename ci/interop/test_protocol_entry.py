import base64
import copy
import json
import unittest
from pathlib import Path

from protocol_entry import (
    missing,
    native_member_receipt,
    protocol_entry_plan,
    rust_member_receipt,
)
from quorum_profile import matrix_committee_size

ROOT = "ab" * 32
CPP_ID = base64.b64encode(b"\x01" * 32).decode()
RUST_ID = base64.b64encode(b"\x02" * 32).decode()
SESSION = "5e" * 32
NATIVE_SESSION = "7a" * 32


def session_line(version, cc=1, shard="0:8000000000000000", session=SESSION):
    block_sync = str(version == 1).lower()
    v2 = str(version == 2).lower()
    return (
        f"SESSION_PROTOCOL: shard={shard} cc_seqno={cc} session_id={session} "
        f"protocol_version={version} block_sync={block_sync} "
        f"observers_in_private_overlay={v2} plumtree={v2} block_sync_overlay={block_sync}\n"
    )


def bsync(role, sent, recv):
    return (
        "BSYNC STAT\n  overlay:        abc\n  shard:          0:8000000000000000\n"
        f"  session:        {SESSION}\n  role:           {role}\n  uptime:         30s\n"
        f"  sent:           {sent}\n  recv:           {recv}\n  precheck_drop:  0\n"
        "  auth_drop:      0\n  send_err:       0\n  leader_mismatch:0\n"
    )


def check(seqno, creator):
    return {
        "block": {"seqno": seqno, "root_hash": base64.b64encode(bytes.fromhex(ROOT)).decode()},
        "created_by": creator,
        "gen_catchain_seqno": 1,
    }


def cached(seqno):
    return (
        f"observer shard=0:8000000000000000: caching candidate "
        f"(0:8000000000000000, {seqno}, rh {ROOT}, fh {'cd' * 32}) (100 bytes)\n"
    )


def native_log(block_sync, private=0, observer=False, traffic=False):
    text = (
        "\x1b[1;33m[ 3][t 1][manager.cpp:4058]\tObserver group policy for "
        f"(0,8000000000000000): enable_block_sync={block_sync}, "
        f"observers_in_private_overlay={private}\x1b[0m\n"
    )
    if observer:
        text += "Created observer group (0,8000000000000000).1 at KEY\n"
    if traffic:
        text += (
            "Overlay_traffic overlay_name=blocksync(0,8000000000000000).1 overlay_id=ID "
            "duration_sec=50.0 out_bytes=10 in_bytes=200 out_packets=1\n"
        )
    return text


def block_sync_receipts():
    rust_log = (
        session_line(1, cc=0, shard="-1:8000000000000000")
        + session_line(1)
        + f"SESSION_LIFECYCLE: observer_started shard=0:8000000000000000 session_id={SESSION} local_key=K\n"
        + cached(5)
        + cached(6)
        + bsync("validator", 10, 12)
        + bsync("observer", 0, 7)
    )
    checks = [check(5, CPP_ID), {**check(6, CPP_ID)}]
    checks[1]["block"] = dict(checks[1]["block"], seqno=6)
    rust = rust_member_receipt(2, rust_log, checks, RUST_ID, {CPP_ID})
    native = native_member_receipt(0, native_log(1, observer=True, traffic=True), [])
    native["observer_sessions"] = {"1": {"rust_led_blocks": 2}}
    return {"0": native, "2": rust}


def classic_receipts():
    rust = rust_member_receipt(
        2, session_line(0, cc=0, shard="-1:8000000000000000") + session_line(0), [], RUST_ID, {CPP_ID}
    )
    native = native_member_receipt(0, native_log(0), [])
    native["observer_sessions"] = {}
    return {"0": native, "2": rust}


class ProtocolEntryTest(unittest.TestCase):
    def test_committed_profiles_are_frozen_and_declared(self):
        base = json.loads(
            Path(__file__).with_name("testnet-v17-private-observer-rotation.json").read_text()
        )
        for version in (0, 1):
            value = json.loads(
                Path(__file__).with_name(f"testnet-v17-protocol{version}.json").read_text()
            )
            self.assertEqual(
                protocol_entry_plan(value),
                {"protocol_version": version, "min_observed_workchain_blocks": 2},
            )
            self.assertEqual(value["consensus"]["protocol_version"], version)
            self.assertEqual(matrix_committee_size(value, 2), 4)
            changed = {k for k in set(base) | set(value) if base.get(k) != value.get(k)}
            self.assertEqual(
                changed,
                {"private_observer", "protocol_entry", "consensus", "expected_zerostate"},
            )
            for key in ["expected_zerostate", "expected_workchain_zerostate"]:
                self.assertIsInstance(value[key], dict)

    def test_plan_refuses_incomplete_or_mixed_cases(self):
        good = json.loads(Path(__file__).with_name("testnet-v17-protocol1.json").read_text())
        protocol_entry_plan(good)
        for change in [
            {"protocol_entry": {"protocol_version": 1}},
            {"protocol_entry": {"protocol_version": 2, "min_observed_workchain_blocks": 2}},
            {"protocol_entry": {"protocol_version": 0, "min_observed_workchain_blocks": 2}},
            {"protocol_entry": {"protocol_version": 1, "min_observed_workchain_blocks": 1}},
            {"shard_validators": 4},
            {"shard_valgroup_lifetime": None},
            {"shard_valgroup_lifetime": 10},
            {"private_observer": {"min_observed_workchain_blocks": 2}},
            {"threshold_fault": {}},
        ]:
            value = {**copy.deepcopy(good), **change}
            with self.assertRaises(ValueError, msg=str(change)):
                protocol_entry_plan(value)
        self.assertIsNone(protocol_entry_plan({}))

    def test_block_sync_entry_completes_only_with_both_directions(self):
        plan = {"protocol_version": 1, "min_observed_workchain_blocks": 2}
        receipts = block_sync_receipts()
        self.assertEqual(missing(receipts, plan, 1), [])
        rust = receipts["2"]
        self.assertEqual(len(rust["observed_blocks"]), 2)
        self.assertEqual(
            [(s["role"], s["sent"], s["recv"]) for s in rust["block_sync_stats"]],
            [("observer", 0, 7), ("validator", 10, 12)],
        )
        # Each missing link keeps the case open.
        for mutate in [
            lambda r: r["2"].update(block_sync_observers={}),
            lambda r: r["2"].update(observed_blocks=r["2"]["observed_blocks"][:1]),
            lambda r: r["0"].update(observer_sessions={"1": {"rust_led_blocks": 1}}),
            lambda r: r["0"].update(observer_groups=[]),
            lambda r: r["0"].update(block_sync_traffic={}),
            lambda r: r["2"].update(block_sync_stats=[]),
            lambda r: r["2"]["sessions"][SESSION].update(block_sync_overlay=False),
            lambda r: r["0"]["observer_policies"][0].update(enable_block_sync=False),
        ]:
            changed = copy.deepcopy(receipts)
            mutate(changed)
            self.assertNotEqual(missing(changed, plan, 1), [])

    def test_v2_observer_path_is_never_accepted(self):
        for version, receipts in [(1, block_sync_receipts()), (0, classic_receipts())]:
            plan = {"protocol_version": version, "min_observed_workchain_blocks": 2}
            self.assertEqual(missing(receipts, plan, 1), [])
            for mutate in [
                lambda r: r["2"].update(v2_observer_groups=1),
                lambda r: r["2"].update(plumtree_publications=1),
                lambda r: r["2"].update(plumtree_deliveries=1),
                lambda r: r["0"]["observer_policies"][0].update(
                    observers_in_private_overlay=True
                ),
            ]:
                changed = copy.deepcopy(receipts)
                mutate(changed)
                self.assertTrue(
                    any("v2 observer path" in reason for reason in missing(changed, plan, 1))
                )
        # A protocol-2 session line is the v2 path even without an observer.
        rust = rust_member_receipt(2, session_line(2), [], RUST_ID, {CPP_ID})
        receipts = {**classic_receipts(), "2": rust}
        self.assertNotEqual(missing(receipts, {"protocol_version": 0,
                                               "min_observed_workchain_blocks": 2}, 1), [])
        log = session_line(0) + (
            "SESSION_LIFECYCLE: create_observer shard=-1:8000000000000000 cc_seqno=0 "
            f"session_id={SESSION} local_key=K\n"
            "Plumtree overlay X published 10 bytes as source S\n"
        )
        rust = rust_member_receipt(2, log, [], RUST_ID, {CPP_ID})
        self.assertEqual((rust["v2_observer_groups"], rust["plumtree_publications"]), (1, 1))

    def test_classic_entry_refuses_any_observer_or_block_sync(self):
        plan = {"protocol_version": 0, "min_observed_workchain_blocks": 2}
        receipts = classic_receipts()
        self.assertEqual(missing(receipts, plan, 1), [])
        for mutate in [
            lambda r: r["2"].update(block_sync_observers={SESSION: "K"}),
            lambda r: r["2"].update(block_sync_stats=[{"role": "validator", "sent": 1, "recv": 1}]),
            lambda r: r["0"].update(observer_groups=[{"catchain_seqno": 1}]),
            lambda r: r["0"].update(block_sync_traffic={"blocksync(0,8000000000000000).1": {}}),
            lambda r: r["0"]["observer_policies"][0].update(enable_block_sync=True),
            lambda r: r["2"].update(sessions={}),
            lambda r: r["0"].update(observer_policies=[]),
        ]:
            changed = copy.deepcopy(receipts)
            mutate(changed)
            self.assertNotEqual(missing(changed, plan, 1), [])
        # Every native member must report.
        self.assertNotEqual(missing(receipts, plan, 2), [])
        # A block-sync session is not the classic entry.
        rust = rust_member_receipt(2, session_line(1), [], RUST_ID, {CPP_ID})
        self.assertNotEqual(missing({**receipts, "2": rust}, plan, 1), [])

    def test_observer_never_counts_its_own_block(self):
        log = cached(5)
        with self.assertRaises(ValueError):
            rust_member_receipt(2, log, [check(5, RUST_ID)], RUST_ID, {CPP_ID})
        receipt = rust_member_receipt(2, log, [check(5, CPP_ID), check(9, CPP_ID)], RUST_ID,
                                      {CPP_ID})
        self.assertEqual([b["seqno"] for b in receipt["observed_blocks"]], [5])
        self.assertTrue(receipt["observed_blocks"][0]["native_creator"])

    def test_native_receipt_reads_policy_observers_and_traffic(self):
        receipt = native_member_receipt(
            0,
            native_log(1, observer=True, traffic=True) * 2,
            ["consensus.0.0.1." + "AB" * 32 + ".observer.KEY", "other"],
        )
        self.assertEqual(
            receipt["observer_policies"],
            [{"workchain": 0, "shard": "8000000000000000", "enable_block_sync": True,
              "observers_in_private_overlay": False}],
        )
        self.assertEqual(receipt["observer_groups"][0]["catchain_seqno"], 1)
        self.assertEqual(
            receipt["block_sync_traffic"],
            {"blocksync(0,8000000000000000).1": {"out_bytes": 20, "in_bytes": 400}},
        )
        self.assertEqual(len(receipt["observer_directories"]), 1)


if __name__ == "__main__":
    unittest.main()
