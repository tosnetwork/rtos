"""Receipt for a Rust private observer of a workchain session.

With Simplex protocol version 2, a total-set member that is not in a
workchain session's committee joins that session's private overlay as an
observer. It receives candidates there, follows finalization without a
signer, accepts finalized blocks, and publishes Plumtree carriers on the
full-node overlays. This module checks that chain of events
in one Rust member's log against workchain blocks whose bodies, states and
masterchain anchors the native block checker has already authenticated.
When the observer is a native member, its consensus directories and
session-logs show the same loop from the other side: the native observer
accepting blocks that Rust members led.
"""

import base64
import json
import re

WORKCHAIN_SHARD = "0:8000000000000000"
OBSERVER = re.compile(
    r"SESSION_LIFECYCLE: create_observer shard=0:8000000000000000 "
    r"cc_seqno=(\d+) session_id=([0-9a-f]+) local_key=(\S+)"
)
OBSERVER_RETIRED = re.compile(
    r"SESSION_LIFECYCLE: observer_retired shard=0:8000000000000000 session_id=([0-9a-f]+) "
)
# Every way a workchain session starts on a node, as a validator or observer.
SESSION_STARTED = re.compile(
    r"SESSION_LIFECYCLE: (?:create_current|create_future|create_observer|promote|keep_current) "
    r"shard=0:8000000000000000 cc_seqno=(\d+) session_id=([0-9a-f]+)"
)
# The driver writes this line into a member's log before it starts the
# member again on the same database.
RESTART_MARK = "INTEROP_DRIVER: restart member "
PLUMTREE_DELIVERED = re.compile(r"Plumtree overlay (\S+) delivered (\d+) bytes from source")
PLUMTREE_DELIVERED_SOURCE = re.compile(
    r"Plumtree overlay (\S+) delivered \d+ bytes from source (\S+)"
)
PLUMTREE_PUBLISHED = re.compile(r"Plumtree overlay (\S+) published \d+ bytes as source (\S+)")
PLUMTREE_RELAYED = re.compile(r"Plumtree overlay (\S+) sent (simple|fec|ihave) to (\S+)")
# A native validator signs its public Plumtree carriers with one outbound
# source per public overlay it is in: the masterchain and the workchain.
NATIVE_SOURCES_PER_VALIDATOR = 2


def attribute_deliveries(follower_log, rust_logs, native_count):
    """Attribute each Plumtree delivery on the follower to the kind of node
    that signed it. Every Rust node logs the source of each publication. The
    only other publishers are the native validators, so a source that no Rust
    node published is native. A source the follower published itself is
    unattributed, and so are all native-looking sources when there are more
    of them than the native validators can sign with."""
    rust = set()
    for log in rust_logs:
        rust.update(source for _, source in PLUMTREE_PUBLISHED.findall(log))
    own = {source for _, source in PLUMTREE_PUBLISHED.findall(follower_log)}
    sources = {}
    for overlay, source in PLUMTREE_DELIVERED_SOURCE.findall(follower_log):
        if source in rust:
            origin = "rust"
        elif source in own:
            origin = "unattributed"
        else:
            origin = "native"
        entry = sources.setdefault(
            source, {"origin": origin, "deliveries": 0, "overlays": set()}
        )
        entry["deliveries"] += 1
        entry["overlays"].add(overlay)
    native = [s for s, e in sources.items() if e["origin"] == "native"]
    if len(native) > NATIVE_SOURCES_PER_VALIDATOR * native_count:
        for source in native:
            sources[source]["origin"] = "unattributed"
    counts = {"rust": 0, "native": 0, "unattributed": 0}
    for entry in sources.values():
        counts[entry["origin"]] += entry["deliveries"]
        entry["overlays"] = sorted(entry["overlays"])
    return {
        **counts,
        "rust_published_sources": len(rust),
        "sources": dict(sorted(sources.items())),
    }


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


NATIVE_OBSERVER_DIR = re.compile(
    r"consensus\.0\.-?\d+\.(\d+)\.([0-9A-Fa-f]{64})\.observer\.\S+"
)
SESSION_INDEX = re.compile(
    r"Session ([0-9a-f]{64}) creating SessionDescription: nodes=\d+, local_idx=v(\d+)"
)


def observer_session(log, cc, session, observed):
    """One observer session's loop in one stretch of a member's log."""
    return {
        "candidates_received": log.count(
            f"SimplexReceiver {session}: received block candidate from source"
        ),
        "observed_blocks": [
            block for block in observed
            if block["catchain_seqno"] == cc
            and accepted_pattern(block["seqno"], block["root_hash"]).search(log)
        ],
    }


def session_closed(session, plan):
    return (
        session["candidates_received"] > 0
        and len(session["observed_blocks"]) >= plan["min_observed_workchain_blocks"]
    )


def rotation_receipt(member, log, workchain_checks):
    """The workchain sessions one Rust member ran, in order, and for each
    observer session whether it was retired. Blocks of every later session
    that the member accepted are counted from natively checked blocks."""
    started = {}
    for cc, session in SESSION_STARTED.findall(log):
        started.setdefault(int(cc), session)
    retired = set(OBSERVER_RETIRED.findall(log))
    observers = {int(cc) for cc, _, _ in OBSERVER.findall(log)}
    sessions = {}
    for cc, session in sorted(started.items()):
        accepted = [
            check["block"]["seqno"]
            for check in workchain_checks
            if check["gen_catchain_seqno"] == cc
            and accepted_pattern(check["block"]["seqno"], check["block"]["root_hash"]).search(log)
        ]
        sessions[str(cc)] = {
            "session_id": session,
            "observer": cc in observers,
            "retired": session in retired,
            "accepted_blocks": sorted(accepted),
        }
    return {"member": member, "sessions": sessions}


def restart_receipt(member, log, workchain_checks, validator_id):
    """The observer loop of one Rust member after the driver restarted it on
    the same database: the stretch of its log after the restart mark must
    show an observer session again, with candidates and accepted natively
    checked blocks, created by no one but the session's committee."""
    marker = RESTART_MARK + str(member)
    if marker not in log:
        return None
    before, after = log.split(marker, 1)
    observed = []
    for check in workchain_checks:
        if check["created_by"] == validator_id:
            continue
        block = check["block"]
        observed.append({"seqno": block["seqno"], "root_hash": block["root_hash"],
                         "catchain_seqno": check["gen_catchain_seqno"]})
    sessions = {}
    for cc, session, _ in OBSERVER.findall(after):
        sessions[str(cc)] = {"session_id": session,
                             **observer_session(after, int(cc), session, observed)}
    observed_before = sorted({int(cc) for cc, _, _ in OBSERVER.findall(before)})
    return {"member": member, "observer_sessions_before": observed_before,
            "observer_sessions_after": sessions}


def rotation_complete(receipts, rotations, restarts, plan):
    """The multi-session plan: Rust observers closed the loop in at least
    `min_observer_sessions` distinct workchain sessions; a Rust member that
    closed an observer loop in session cc retired that observer and then ran
    a later session in which it accepted natively checked blocks; and, when
    declared, a restarted Rust observer closed the loop again after its
    restart."""
    closed = {}
    for member, receipt in receipts.items():
        if receipt is None or receipt.get("language") == "cpp" or member == "follower":
            continue
        for cc, session in receipt["observer_sessions"].items():
            if session_closed(session, plan):
                closed.setdefault(int(cc), set()).add(member)
    if len(closed) < plan.get("min_observer_sessions", 1):
        return False
    rotated = False
    for member, rotation in rotations.items():
        sessions = {int(cc): item for cc, item in rotation["sessions"].items()}
        for cc, members in closed.items():
            if member not in members or not sessions.get(cc, {}).get("retired"):
                continue
            if any(later > cc and item["accepted_blocks"] for later, item in sessions.items()):
                rotated = True
    if not rotated:
        return False
    if plan.get("restart_observer"):
        return any(
            receipt is not None
            and any(session_closed(item, plan)
                    for item in receipt["observer_sessions_after"].values())
            for receipt in restarts.values()
        )
    return True


def restart_candidate(receipt, plan):
    """The first observer session a Rust member has closed, if any: the
    driver restarts that member while the session may still run."""
    if receipt is None or receipt.get("language") == "cpp":
        return None
    for cc, session in sorted(receipt["observer_sessions"].items(), key=lambda i: int(i[0])):
        if session_closed(session, plan):
            return int(cc)
    return None


def native_member_receipt(member, consensus_dirs, session_logs, rust_logs):
    """Observed workchain blocks of one native member, or None without an
    observer session. The native node names an observer session's
    consensus directory `...<cc>.<session>.observer.<key>`, and its
    session-logs record each block that session accepted, by slot. The leader
    of a slot is `(slot // slots_per_leader_window) % total_validators`. Rust
    committee members log their own index in each session, so blocks led by a
    Rust member are counted separately: they show that the native observer
    accepted Rust-created candidates."""
    observers = {}
    for name in consensus_dirs:
        match = NATIVE_OBSERVER_DIR.fullmatch(name)
        if match:
            observers[int(match.group(1))] = match.group(2).lower()
    if not observers:
        return None
    by_id = {
        base64.b64encode(bytes.fromhex(session)).decode(): (cc, session)
        for cc, session in observers.items()
    }
    rust_index = {}
    for rust_member, log in rust_logs.items():
        for session, index in SESSION_INDEX.findall(log):
            rust_index.setdefault(session, {})[int(index)] = rust_member
    sessions = {
        str(cc): {"session_id": session, "observer_index": None,
                  "accepted_blocks": 0, "accepted_by_leader": {}, "rust_led_blocks": 0}
        for cc, session in observers.items()
    }
    headers = {}
    accepted = {cc: [] for cc in observers}
    for line in session_logs.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if record.get("@type") != "consensus.stats.events" or record.get("id") not in by_id:
            continue
        cc, _ = by_id[record["id"]]
        for item in record.get("events", []):
            event = item.get("event", {})
            if event.get("@type") == "consensus.stats.id":
                headers[cc] = event
            elif event.get("@type") == "consensus.stats.blockAccepted":
                accepted[cc].append(event["id"]["slot"])
    for cc, session in observers.items():
        header = headers.get(cc)
        entry = sessions[str(cc)]
        if header is None:
            continue
        entry["observer_index"] = header["idx"]
        if header["idx"] != -1:
            raise ValueError(f"Native {member} signs in a session it observes")
        window, count = header["slots_per_leader_window"], header["total_validators"]
        leaders = {}
        for slot in accepted[cc]:
            leader = (slot // window) % count
            leaders[leader] = leaders.get(leader, 0) + 1
        rust = rust_index.get(session, {})
        entry["accepted_blocks"] = len(accepted[cc])
        entry["accepted_by_leader"] = {
            str(index): {"blocks": blocks, "member": rust.get(index)}
            for index, blocks in sorted(leaders.items())
        }
        entry["rust_led_blocks"] = sum(
            blocks for index, blocks in leaders.items() if index in rust
        )
    return {"member": member, "language": "cpp", "observer_sessions": sessions}


def native_complete(receipt, plan):
    """A native observer closes the cross-implementation loop when it
    accepted at least the declared number of blocks led by Rust members."""
    return receipt is not None and any(
        session["rust_led_blocks"] >= plan["min_observed_workchain_blocks"]
        for session in receipt["observer_sessions"].values()
    )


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
