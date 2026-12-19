"""Private observer receipts and the declared profile boundary."""
import base64
import json
import unittest
from pathlib import Path

from private_observer import (
    RESTART_MARK,
    attribute_deliveries,
    complete,
    member_receipt,
    native_complete,
    native_member_receipt,
    restart_candidate,
    restart_receipt,
    rotation_complete,
    rotation_receipt,
)
from quorum_profile import matrix_committee_size, private_observer_plan

PLAN = {'min_observed_workchain_blocks': 2}
SESSION = 'ab' * 32
ROOTS = [base64.b64encode(bytes([n]) * 32).decode() for n in range(4)]
OBSERVER_ID = base64.b64encode(b'\x07' * 32).decode()
CREATOR_ID = base64.b64encode(b'\x01' * 32).decode()


def profile(**changes):
    value = {'validator_count': 4, 'shard_validators': 3,
             'private_observer': dict(PLAN), 'consensus': {'protocol_version': 2}}
    value.update(changes)
    return value


def check(seqno, cc=2, creator=CREATOR_ID):
    return {'block': {'seqno': seqno, 'root_hash': ROOTS[seqno]},
            'gen_catchain_seqno': cc, 'created_by': creator}


def accepted(seqno):
    root = base64.b64decode(ROOTS[seqno]).hex()
    return ('state_resolver_cache.prune_finalized finalized='
            f'(0:8000000000000000, {seqno}, rh {root}, fh {"0" * 64}) pruned=0 retained=1\n')


PREPARED = {'sessions': [
    {'shard': '-1:8000000000000000', 'masterchain': True, 'catchain_seqno': 0},
    {'shard': '0:8000000000000000', 'masterchain': False, 'catchain_seqno': 1},
]}
LOG = (
    f'SESSION_LIFECYCLE: create_observer shard=0:8000000000000000 cc_seqno=2 '
    f'session_id={SESSION} local_key=KEY\n'
    f'SimplexReceiver {SESSION}: received block candidate from source 1, slot=4\n'
    f'SESSION_LIFECYCLE: transition shard=0:8000000000000000 cc_seqno=2 '
    f'session_id={SESSION} sync -> active (first finalized block received)\n'
    + accepted(1) + accepted(2)
    + 'Plumtree overlay OVL delivered 512 bytes from source SRC\n'
    + 'Plumtree overlay OVL sent fec to PEER\n'
)


class PrivateObserverTests(unittest.TestCase):
    def test_declared_profile_admits_one_observer_per_workchain_session(self):
        self.assertEqual(private_observer_plan(profile()), PLAN)
        self.assertEqual(matrix_committee_size(profile(), 2), 4)
        self.assertIsNone(private_observer_plan({'shard_validators': 4}))
        bad = [
            profile(shard_validators=4), profile(shard_validators=2),
            profile(validator_count=6, shard_validators=5),
            profile(consensus={'protocol_version': 1}),
            profile(private_observer={'min_observed_workchain_blocks': 1}),
            profile(private_observer={**PLAN, 'extra': 1}),
            profile(private_observer=True),
            profile(observer_budget={}),
        ]
        for value in bad:
            with self.assertRaises(ValueError, msg=json.dumps(value)):
                matrix_committee_size(value, 2)

    def test_observer_loop_requires_candidates_acceptance_and_plumtree(self):
        checks = [check(1), check(2), check(3, cc=1)]
        receipt = member_receipt(3, LOG, PREPARED, checks, OBSERVER_ID)
        session = receipt['observer_sessions']['2']
        self.assertEqual(session['candidates_received'], 1)
        self.assertTrue(session['became_active'])
        self.assertEqual([b['seqno'] for b in session['observed_blocks']], [1, 2])
        self.assertEqual(receipt['provisioned_workchain_sessions'], [1])
        self.assertTrue(complete(receipt, PLAN))
        self.assertIsNone(member_receipt(3, accepted(1), PREPARED, checks, OBSERVER_ID))
        self.assertFalse(complete(None, PLAN))

    def test_each_missing_link_keeps_the_loop_open(self):
        checks = [check(1), check(2)]
        for removed in [
            f'SimplexReceiver {SESSION}: received block candidate from source 1, slot=4\n',
            accepted(2),
            'Plumtree overlay OVL sent fec to PEER\n',
        ]:
            self.assertIn(removed, LOG)
            receipt = member_receipt(3, LOG.replace(removed, ''), PREPARED, checks, OBSERVER_ID)
            self.assertFalse(complete(receipt, PLAN), removed)
        # Blocks of another catchain, or an unchecked root, are not observed.
        receipt = member_receipt(3, LOG, PREPARED, [check(1), check(2, cc=1)], OBSERVER_ID)
        self.assertFalse(complete(receipt, PLAN))

    def test_observer_never_signs_or_creates_in_its_session(self):
        signed = {'sessions': PREPARED['sessions'] + [
            {'shard': '0:8000000000000000', 'masterchain': False, 'catchain_seqno': 2}]}
        with self.assertRaisesRegex(ValueError, 'provisioned to sign'):
            member_receipt(3, LOG, signed, [check(1)], OBSERVER_ID)
        with self.assertRaisesRegex(ValueError, 'created a block'):
            member_receipt(3, LOG, PREPARED, [check(1, creator=OBSERVER_ID)], OBSERVER_ID)

    def test_deliveries_are_attributed_to_their_signers(self):
        rust = [('Plumtree overlay MC published 700 bytes as source R1\n'
                 'Plumtree overlay WC published 900 bytes as source R2\n'),
                'Plumtree overlay MC published 700 bytes as source R3\n']
        follower = ('Plumtree overlay MC delivered 700 bytes from source R1\n'
                    'Plumtree overlay WC delivered 900 bytes from source R2\n'
                    'Plumtree overlay MC delivered 700 bytes from source N1\n'
                    'Plumtree overlay WC delivered 700 bytes from source N1\n'
                    'Plumtree overlay WC delivered 700 bytes from source N2\n')
        receipt = attribute_deliveries(follower, rust, 1)
        self.assertEqual((receipt['rust'], receipt['native'], receipt['unattributed']), (2, 3, 0))
        self.assertEqual(receipt['sources']['N1'], {
            'origin': 'native', 'deliveries': 2, 'overlays': ['MC', 'WC']})
        self.assertEqual(receipt['rust_published_sources'], 3)
        # Without native validators, a source no Rust node published is unknown.
        receipt = attribute_deliveries(follower, rust, 0)
        self.assertEqual((receipt['rust'], receipt['native'], receipt['unattributed']), (2, 0, 3))
        # More native-looking sources than one native validator signs with.
        extra = follower + 'Plumtree overlay MC delivered 1 bytes from source N3\n'
        self.assertEqual(attribute_deliveries(extra, rust, 1)['unattributed'], 4)
        # The follower's own publications are never credited to a validator.
        own = follower + 'Plumtree overlay MC published 700 bytes as source N2\n'
        receipt = attribute_deliveries(own, rust, 1)
        self.assertEqual(receipt['sources']['N2']['origin'], 'unattributed')
        # Without Rust publication logs every Rust delivery would be miscounted.
        self.assertEqual(attribute_deliveries(follower, [], 1)['unattributed'], 5)

    def test_native_observer_accepts_rust_led_blocks(self):
        session = 'cd' * 32
        session_id = base64.b64encode(bytes.fromhex(session)).decode()
        dirs = [f'consensus.0.9223372036854775808.1.{session.upper()}.observer.KEY=',
                'consensus.-1.9223372036854775808.0.' + 'EF' * 32]

        def logs(idx, slots):
            events = [{'event': {'@type': 'consensus.stats.id', 'idx': idx,
                                 'total_validators': 3, 'slots_per_leader_window': 4}}]
            events += [{'event': {'@type': 'consensus.stats.blockAccepted',
                                  'id': {'slot': slot, 'hash': 'H'}}} for slot in slots]
            other = {'@type': 'consensus.stats.events', 'id': 'other', 'events': events}
            return (json.dumps({'@type': 'consensus.stats.events', 'id': session_id,
                                'events': events}) + '\n' + json.dumps(other) + '\nnot json\n')

        rust = {2: f'Session {session} creating SessionDescription: nodes=3, local_idx=v001\n',
                3: f'Session {session} creating SessionDescription: nodes=3, local_idx=v000\n'}
        # Slots 0-3 lead index 0 (member 3), 4-7 index 1 (member 2), 8-11 index 2.
        receipt = native_member_receipt(1, dirs, logs(-1, [0, 1, 5, 9, 12]), rust)
        entry = receipt['observer_sessions']['1']
        self.assertEqual(entry['accepted_blocks'], 5)
        self.assertEqual(entry['accepted_by_leader'], {
            '0': {'blocks': 3, 'member': 3}, '1': {'blocks': 1, 'member': 2},
            '2': {'blocks': 1, 'member': None}})
        self.assertEqual(entry['rust_led_blocks'], 4)
        self.assertTrue(native_complete(receipt, PLAN))
        # Blocks led only by the native member do not close the loop.
        self.assertFalse(native_complete(native_member_receipt(1, dirs, logs(-1, [8, 9]), rust), PLAN))
        # Without Rust committee indexes no block counts as Rust-led.
        self.assertFalse(native_complete(native_member_receipt(1, dirs, logs(-1, [0, 1]), {}), PLAN))
        # No observer directory, no receipt; a signing index is refused.
        self.assertIsNone(native_member_receipt(1, dirs[1:], logs(-1, [0]), rust))
        self.assertFalse(native_complete(None, PLAN))
        with self.assertRaisesRegex(ValueError, 'signs in a session it observes'):
            native_member_receipt(1, dirs, logs(2, [0]), rust)

    def test_follower_and_native_receipts_gate_the_run(self):
        from mixed_matrix import attributed_follower, complete_observer

        def follower(rust, native, unattributed):
            return {'attribution': {'rust': rust, 'native': native, 'unattributed': unattributed}}

        self.assertTrue(attributed_follower(follower(3, 2, 0), 1))
        self.assertTrue(attributed_follower(follower(3, 0, 0), 0))
        self.assertFalse(attributed_follower(follower(3, 2, 1), 1))
        self.assertFalse(attributed_follower(follower(0, 2, 0), 1))
        self.assertFalse(attributed_follower(follower(3, 0, 0), 1))
        native = {'language': 'cpp', 'observer_sessions': {'1': {'rust_led_blocks': 2}}}
        self.assertTrue(complete_observer(native, PLAN))
        native['observer_sessions']['1']['rust_led_blocks'] = 1
        self.assertFalse(complete_observer(native, PLAN))

    def test_follower_meets_validators_at_any_sampled_head(self):
        import tempfile

        import mixed_matrix

        def block(seqno):
            return {'workchain': -1, 'shard': str(-(1 << 63)), 'seqno': seqno,
                    'root_hash': f'R{seqno}', 'file_hash': f'F{seqno}'}

        def info(seqno, state=None):
            return {'last': block(seqno), 'state_root_hash': state or f'S{seqno}'}

        heads = []
        original = mixed_matrix.rpc
        mixed_matrix.rpc = lambda endpoint, method: heads.pop(0)
        try:
            with tempfile.TemporaryDirectory() as directory:
                follower = {'directory': Path(directory), 'endpoint': 'follower'}
                (follower['directory'] / 'node.log').write_text(
                    'Plumtree overlay MC delivered 7 bytes from source R1\n')
                rust = [{'directory': follower['directory']}]
                validators = [{mixed_matrix.identity(block(s)): info(s) for s in (3, 6)},
                              {mixed_matrix.identity(block(s)): info(s) for s in (3, 7)}]
                heads[:] = [info(5), info(3), info(8), info(6, 'other')]
                receipt = mixed_matrix.follower_receipt(follower, validators, rust, 0)
                self.assertFalse(receipt['common_masterchain_block'])
                receipt = mixed_matrix.follower_receipt(follower, validators, rust, 0)
                self.assertEqual(receipt['common_masterchain_seqno'], 3)
                # Now ahead of every validator sample, the follower still met
                # them at MC3.
                receipt = mixed_matrix.follower_receipt(follower, validators, rust, 0)
                self.assertEqual(receipt['masterchain_seqno'], 8)
                self.assertEqual(receipt['common_masterchain_seqno'], 3)
                self.assertTrue(receipt['common_masterchain_block'])
                # A block every validator saw, with another state root, does not count.
                fresh = {'directory': follower['directory'], 'endpoint': 'follower'}
                validators = [{mixed_matrix.identity(block(6)): info(6)}] * 2
                receipt = mixed_matrix.follower_receipt(fresh, validators, rust, 0)
                self.assertIsNone(receipt['common_masterchain_seqno'])
        finally:
            mixed_matrix.rpc = original

    def test_rotation_plan_is_a_separate_declared_case(self):
        rotation = {**PLAN, 'min_observer_sessions': 2, 'restart_observer': True}
        value = profile(private_observer=dict(rotation), shard_valgroup_lifetime=60)
        self.assertEqual(private_observer_plan(value), rotation)
        bad = [
            profile(private_observer={**PLAN, 'min_observer_sessions': 2}, shard_valgroup_lifetime=60),
            profile(private_observer={**rotation, 'min_observer_sessions': 1}, shard_valgroup_lifetime=60),
            profile(private_observer={**rotation, 'restart_observer': 1}, shard_valgroup_lifetime=60),
            profile(private_observer=dict(rotation)),
            profile(private_observer=dict(rotation), shard_valgroup_lifetime=10),
            profile(private_observer=dict(rotation), shard_valgroup_lifetime=60.0),
            profile(shard_valgroup_lifetime=60),
        ]
        for value in bad:
            with self.assertRaises(ValueError, msg=json.dumps(value)):
                private_observer_plan(value)

    def test_rotation_requires_two_sessions_retirement_later_blocks_and_restart(self):
        plan = {**PLAN, 'min_observer_sessions': 2, 'restart_observer': True}
        other = 'cd' * 32
        later = 'ef' * 32

        def observer(cc, session):
            return (f'SESSION_LIFECYCLE: create_observer shard=0:8000000000000000 '
                    f'cc_seqno={cc} session_id={session} local_key=KEY\n'
                    f'SimplexReceiver {session}: received block candidate from source 1, slot=4\n')

        retired = (f'SESSION_LIFECYCLE: observer_retired shard=0:8000000000000000 '
                   f'session_id={SESSION} local_key=KEY\n')
        validator = (f'SESSION_LIFECYCLE: create_current shard=0:8000000000000000 cc_seqno=3 '
                     f'session_id={later} consensus=simplex local_key=KEY\n')
        checks = [check(1), check(2), check(3, cc=3), check(1, cc=4), check(2, cc=4)]
        # Member 3 observes cc 2, is restarted, observes cc 2 again, retires
        # it and validates cc 3; member 2 observes cc 4.
        log3 = (observer(2, SESSION) + accepted(1) + 'Plumtree overlay OVL sent fec to PEER\n'
                + RESTART_MARK + '3\n' + observer(2, SESSION) + accepted(1) + accepted(2)
                + retired + validator + accepted(3))
        log2 = observer(4, other) + accepted(1) + accepted(2) + 'Plumtree overlay OVL sent fec to PEER\n'
        logs = {'3': log3, '2': log2}
        receipts = {m: member_receipt(int(m), log, PREPARED, checks, OBSERVER_ID)
                    for m, log in logs.items()}
        self.assertEqual(restart_candidate(receipts['3'], plan), 2)
        self.assertIsNone(restart_candidate(None, plan))
        rotations = {m: rotation_receipt(m, log, checks) for m, log in logs.items()}
        self.assertEqual(rotations['3']['sessions']['2']['retired'], True)
        self.assertEqual(rotations['3']['sessions']['3'],
                         {'session_id': later, 'observer': False, 'retired': False,
                          'accepted_blocks': [3]})
        restarts = {'3': restart_receipt(3, log3, checks, OBSERVER_ID)}
        self.assertIsNone(restart_receipt(2, log2, checks, OBSERVER_ID))
        self.assertEqual(restarts['3']['observer_sessions_before'], [2])
        self.assertEqual(
            [b['seqno'] for b in restarts['3']['observer_sessions_after']['2']['observed_blocks']],
            [1, 2])
        self.assertTrue(rotation_complete(receipts, rotations, restarts, plan))
        # Each missing link keeps the rotation case open.
        self.assertFalse(rotation_complete({'3': receipts['3']}, rotations, restarts, plan))
        unretired = {**rotations, '3': rotation_receipt('3', log3.replace(retired, ''), checks)}
        self.assertFalse(rotation_complete(receipts, unretired, restarts, plan))
        idle = {**rotations, '3': rotation_receipt('3', log3.replace(accepted(3), ''), checks)}
        self.assertFalse(rotation_complete(receipts, idle, restarts, plan))
        self.assertFalse(rotation_complete(receipts, rotations, {}, plan))
        short = log3.replace(RESTART_MARK + '3\n' + observer(2, SESSION) + accepted(1) + accepted(2),
                             RESTART_MARK + '3\n' + observer(2, SESSION) + accepted(1))
        self.assertFalse(rotation_complete(
            receipts, rotations, {'3': restart_receipt(3, short, checks, OBSERVER_ID)}, plan))
        # A native receipt never counts as a Rust observer session.
        native = {'2': {'language': 'cpp', 'observer_sessions': {}}, '3': receipts['3']}
        self.assertFalse(rotation_complete(native, rotations, restarts, plan))

    def test_committed_rotation_profile_is_frozen_and_declared(self):
        base = json.loads(Path(__file__).with_name('testnet-v17-private-observer.json').read_text())
        value = json.loads(
            Path(__file__).with_name('testnet-v17-private-observer-rotation.json').read_text())
        self.assertEqual(private_observer_plan(value)['min_observer_sessions'], 2)
        self.assertEqual(matrix_committee_size(value, 1), 4)
        changed = {k for k in set(base) | set(value) if base.get(k) != value.get(k)}
        self.assertEqual(changed, {'shard_valgroup_lifetime', 'private_observer',
                                   'expected_zerostate'})
        self.assertEqual(value['expected_workchain_zerostate'], base['expected_workchain_zerostate'])

    def test_committed_profile_is_frozen_and_declared(self):
        value = json.loads(Path(__file__).with_name('testnet-v17-private-observer.json').read_text())
        self.assertEqual(private_observer_plan(value), PLAN)
        self.assertEqual(matrix_committee_size(value, 2), 4)
        for key in ['expected_zerostate', 'expected_workchain_zerostate']:
            self.assertIsInstance(value[key], dict)


if __name__ == '__main__':
    unittest.main()
