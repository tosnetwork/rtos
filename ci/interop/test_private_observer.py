"""Private observer receipts and the declared profile boundary."""
import base64
import json
from pathlib import Path
import unittest

from private_observer import attribute_deliveries, complete, member_receipt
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
        rust = ['Plumtree overlay MC published 700 bytes as source R1\n'
                'Plumtree overlay WC published 900 bytes as source R2\n',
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

    def test_committed_profile_is_frozen_and_declared(self):
        value = json.loads(Path(__file__).with_name('testnet-v17-private-observer.json').read_text())
        self.assertEqual(private_observer_plan(value), PLAN)
        self.assertEqual(matrix_committee_size(value, 2), 4)
        for key in ['expected_zerostate', 'expected_workchain_zerostate']:
            self.assertIsInstance(value[key], dict)


if __name__ == '__main__':
    unittest.main()
