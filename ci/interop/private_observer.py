"""Receipt for a Rust private observer of a workchain session.

With Simplex protocol version 2, a total-set member that is not in a
workchain session's committee joins that session's private overlay as an
observer. It receives candidates there, follows finalization without a
signer, accepts finalized blocks, and publishes Plumtree carriers on the
full-node overlays. This module checks that chain of events
in one Rust member's log against workchain blocks whose bodies, states and
masterchain anchors the native block checker has already authenticated.
"""

import base64
import re

WORKCHAIN_SHARD = "0:8000000000000000"
OBSERVER = re.compile(
    r"SESSION_LIFECYCLE: create_observer shard=0:8000000000000000 "
    r"cc_seqno=(\d+) session_id=([0-9a-f]+) local_key=(\S+)"
)
PLUMTREE_DELIVERED = re.compile(r"Plumtree overlay (\S+) delivered (\d+) bytes from source")
PLUMTREE_RELAYED = re.compile(r"Plumtree overlay (\S+) sent (simple|fec|ihave) to (\S+)")


def accepted_pattern(seqno, root_hash):
    root = base64.b64decode(root_hash).hex()
    return re.compile(
        r"state_resolver_cache.prune_finalized finalized=\(0:8000000000000000, "
        + str(seqno)
        + r", rh "
        + root
        + r","
    )


def validator_workchain_sessions(prepared):
    return {
        session["catchain_seqno"]
        for session in prepared["sessions"]
        if not session["masterchain"] and session["shard"].startswith("0:")
    }


def member_receipt(member, log, prepared, workchain_checks, validator_id):
    """Observed workchain blocks of one Rust member, or None without an
    observer session. `workchain_checks` holds native checker results."""
    observers = {}
    for cc, session, local_key in OBSERVER.findall(log):
        observers.setdefault(int(cc), {"session_id": session, "local_key": local_key})
    if not observers:
        return None
    provisioned = validator_workchain_sessions(prepared)
    if provisioned & set(observers):
        raise ValueError(
            f"Rust {member} observes a workchain session it was provisioned to sign"
        )
    observed = []
    for check in workchain_checks:
        cc = check["gen_catchain_seqno"]
        if cc not in observers:
            continue
        block = check["block"]
        if check["created_by"] == validator_id:
            raise ValueError(f"Rust {member} created a block of a session it observes")
        if accepted_pattern(block["seqno"], block["root_hash"]).search(log):
            observed.append(
                {
                    "seqno": block["seqno"],
                    "root_hash": block["root_hash"],
                    "catchain_seqno": cc,
                    "created_by": check["created_by"],
                }
            )
    sessions = {}
    for cc, item in observers.items():
        session = item["session_id"]
        sessions[str(cc)] = {
            **item,
            "candidates_received": log.count(
                f"SimplexReceiver {session}: received block candidate from source"
            ),
            "became_active": f"session_id={session} sync -> active" in log,
            "observed_blocks": [b for b in observed if b["catchain_seqno"] == cc],
        }
    delivered = PLUMTREE_DELIVERED.findall(log)
    relayed = PLUMTREE_RELAYED.findall(log)
    return {
        "member": member,
        "validator_id": validator_id,
        "provisioned_workchain_sessions": sorted(provisioned),
        "observer_sessions": sessions,
        "plumtree_deliveries": len(delivered),
        "plumtree_relays": len(relayed),
        "plumtree_overlays": sorted({overlay for overlay, _ in delivered}),
    }


def complete(receipt, plan):
    """An observer session closes its loop when it received candidates on the
    private overlay and accepted the declared number of natively checked
    blocks, and the member published Plumtree carriers. A validator member
    advertises that it does not receive Plumtree broadcasts, as the reference
    original sender does, so deliveries are checked on a non-validator
    follower instead."""
    if receipt is None or receipt["plumtree_relays"] < 1:
        return False
    return any(
        session["candidates_received"] > 0
        and len(session["observed_blocks"]) >= plan["min_observed_workchain_blocks"]
        for session in receipt["observer_sessions"].values()
    )
