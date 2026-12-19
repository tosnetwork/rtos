"""Receipts for the Simplex protocol 0 (classic) and protocol 1 (block-sync)
production entries in a mixed network.

ConfigParam 30 selects the Simplex protocol of every session. Protocol 0 is
the classic private session: a total-set member outside a session's committee
gets no observer of any kind and follows the chain through the public
full-node overlays. Protocol 1 adds a per-session block-sync overlay: every
committee member broadcasts its candidates there and a total-set member
outside the committee runs a block-sync observer on it. Protocol 2 instead
puts such members into the private overlay as observers and enables Plumtree;
these receipts require that this v2 path was never taken.

Each Rust member logs one `SESSION_PROTOCOL` line per Simplex session it
builds, naming the protocol and whether the session's block-sync overlay was
attached. A Rust block-sync observer logs its start, the candidates it cached
from the overlay (trace level, `block_sync_observer` target), and periodic
`BSYNC STAT` counters, as Rust committee members do for their side of the
overlay. A native member logs the observer policy it derived from the same
configuration, every observer group it created, and the traffic of each
block-sync overlay it joined.
"""

import re
from base64 import b64decode

from private_observer import NATIVE_OBSERVER_DIR, PLUMTREE_DELIVERED, PLUMTREE_PUBLISHED

PLAN_KEYS = {"protocol_version", "min_observed_workchain_blocks"}
# A protocol-2 observer group of any shard: the observer in the private overlay.
V2_OBSERVER = re.compile(r"SESSION_LIFECYCLE: create_observer shard=")
SESSION_PROTOCOL = re.compile(
    r"SESSION_PROTOCOL: shard=(\S+) cc_seqno=(\d+) session_id=([0-9a-f]+) "
    r"protocol_version=(\d+) block_sync=(true|false) "
    r"observers_in_private_overlay=(true|false) plumtree=(true|false) "
    r"block_sync_overlay=(true|false)"
)
BLOCK_SYNC_OBSERVER = re.compile(
    r"SESSION_LIFECYCLE: observer_started shard=0:8000000000000000 "
    r"session_id=([0-9a-f]+) local_key=(\S+)"
)
CACHED_CANDIDATE = re.compile(
    r"observer shard=0:8000000000000000: caching candidate "
    r"\(0:8000000000000000, (\d+), rh ([0-9a-f]{64}),"
)
BSYNC_STAT = re.compile(
    r"BSYNC STAT\s+overlay:\s+(\S+)\s+shard:\s+(\S+)\s+session:\s+(\S+)\s+"
    r"role:\s+(\S+)\s+uptime:\s+\d+s\s+sent:\s+(\d+)\s+recv:\s+(\d+)\s+"
    r"precheck_drop:\s+(\d+)\s+auth_drop:\s+(\d+)"
)
NATIVE_POLICY = re.compile(
    r"Observer group policy for \((-?\d+),([0-9A-Fa-f]+)\): "
    r"enable_block_sync=(\d), observers_in_private_overlay=(\d)"
)
NATIVE_OBSERVER_CREATED = re.compile(
    r"Created observer group \((-?\d+),([0-9A-Fa-f]+)\)\.(\d+) at (\S+)"
)
NATIVE_BLOCK_SYNC_TRAFFIC = re.compile(
    r"Overlay_traffic overlay_name=blocksync\((-?\d+),([0-9A-Fa-f]+)\)\.(\d+) "
    r"overlay_id=\S+ duration_sec=\S+ out_bytes=(\d+) in_bytes=(\d+)"
)
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def protocol_entry_plan(profile):
    """The declared protocol-entry case, or None. The case needs one
    total-set member outside every workchain committee, so that each
    workchain session has a member that protocol 1 makes a block-sync
    observer and protocol 0 leaves without any observer, and a shard catchain
    lifetime short enough for that member to change during the run."""
    plan = profile.get("protocol_entry")
    if plan is None:
        return None
    if type(plan) is not dict or set(plan) != PLAN_KEYS:
        raise ValueError("Protocol entry case requires the complete declared plan")
    version = plan["protocol_version"]
    if type(version) is not int or version not in (0, 1):
        raise ValueError("Protocol entry case covers Simplex protocol 0 or 1 only")
    if profile.get("consensus", {}).get("protocol_version") != version:
        raise ValueError("Protocol entry plan differs from the configured protocol")
    blocks = plan["min_observed_workchain_blocks"]
    if type(blocks) is not int or blocks != 2:
        raise ValueError("Protocol entry case requires two observed workchain blocks")
    suites = profile.get("validator_consensus_algorithms")
    members = len(suites) if isinstance(suites, list) else None
    if members is None or profile.get("shard_validators") != members - 1:
        raise ValueError(
            "Protocol entry case requires exactly one member outside each workchain committee"
        )
    lifetime = profile.get("shard_valgroup_lifetime")
    if type(lifetime) is not int or not 30 <= lifetime <= 600:
        raise ValueError("Protocol entry case requires a shard catchain lifetime of 30..600 s")
    if any(
        profile.get(key) is not None
        for key in [
            "private_observer",
            "role_matrix",
            "threshold_fault",
            "observer_budget",
            "weighted_quorum_pause",
            "initial_probe_pause",
            "validator_weights",
        ]
    ):
        raise ValueError("Protocol entry case must be a separate declared case")
    return dict(plan)


def _bool(text):
    return text == "true"


def rust_member_receipt(member, log, workchain_checks, validator_id, native_ids):
    """One Rust member's protocol entries. `workchain_checks` are native
    checker results; `native_ids` are the creator IDs of native members."""
    sessions = {}
    for shard, cc, session, version, block_sync, private, plumtree, attached in (
        SESSION_PROTOCOL.findall(log)
    ):
        sessions.setdefault(
            session,
            {
                "shard": shard,
                "catchain_seqno": int(cc),
                "protocol_version": int(version),
                "block_sync": _bool(block_sync),
                "observers_in_private_overlay": _bool(private),
                "plumtree": _bool(plumtree),
                "block_sync_overlay": _bool(attached),
            },
        )
    observers = {}
    for session, local_key in BLOCK_SYNC_OBSERVER.findall(log):
        observers.setdefault(session, local_key)
    cached = {(int(seqno), root) for seqno, root in CACHED_CANDIDATE.findall(log)}
    observed = []
    for check in workchain_checks:
        block = check["block"]
        root = b64decode(block["root_hash"]).hex()
        if (int(block["seqno"]), root) not in cached:
            continue
        if check["created_by"] == validator_id:
            raise ValueError(f"Rust {member} cached its own block as an observer")
        observed.append(
            {
                "seqno": int(block["seqno"]),
                "root_hash": block["root_hash"],
                "catchain_seqno": check["gen_catchain_seqno"],
                "created_by": check["created_by"],
                "native_creator": check["created_by"] in native_ids,
            }
        )
    stats = {}
    for overlay, shard, session, role, sent, recv, precheck, auth in BSYNC_STAT.findall(log):
        entry = stats.setdefault(
            (session, role),
            {"overlay": overlay, "shard": shard, "session": session, "role": role,
             "sent": 0, "recv": 0, "precheck_drop": 0, "auth_drop": 0},
        )
        # Counters are cumulative; the last dump of a session is its total.
        for key, value in [("sent", sent), ("recv", recv),
                           ("precheck_drop", precheck), ("auth_drop", auth)]:
            entry[key] = max(entry[key], int(value))
    return {
        "member": member,
        "language": "rust",
        "validator_id": validator_id,
        "sessions": sessions,
        "block_sync_observers": observers,
        "observed_blocks": observed,
        "block_sync_stats": sorted(stats.values(), key=lambda e: (e["session"], e["role"])),
        "v2_observer_groups": len(V2_OBSERVER.findall(log)),
        "plumtree_publications": len(PLUMTREE_PUBLISHED.findall(log)),
        "plumtree_deliveries": len(PLUMTREE_DELIVERED.findall(log)),
    }


def native_member_receipt(member, log, consensus_dirs):
    """One native member's protocol entries from its own log and consensus
    directory names."""
    clean = ANSI.sub("", log)
    policies = sorted(
        {
            (int(wc), shard.upper(), int(block_sync), int(private))
            for wc, shard, block_sync, private in NATIVE_POLICY.findall(clean)
        }
    )
    created = sorted(
        {(int(wc), shard.upper(), int(cc), key) for wc, shard, cc, key in
         NATIVE_OBSERVER_CREATED.findall(clean)}
    )
    traffic = {}
    for wc, shard, cc, out_bytes, in_bytes in NATIVE_BLOCK_SYNC_TRAFFIC.findall(clean):
        entry = traffic.setdefault(
            f"blocksync({wc},{shard.upper()}).{cc}", {"out_bytes": 0, "in_bytes": 0}
        )
        entry["out_bytes"] += int(out_bytes)
        entry["in_bytes"] += int(in_bytes)
    return {
        "member": member,
        "language": "cpp",
        "observer_policies": [
            {"workchain": wc, "shard": shard, "enable_block_sync": bool(bs),
             "observers_in_private_overlay": bool(private)}
            for wc, shard, bs, private in policies
        ],
        "observer_groups": [
            {"workchain": wc, "shard": shard, "catchain_seqno": cc, "local_key": key}
            for wc, shard, cc, key in created
        ],
        "observer_directories": sorted(
            name for name in consensus_dirs if NATIVE_OBSERVER_DIR.fullmatch(name)
        ),
        "block_sync_traffic": dict(sorted(traffic.items())),
    }


def _never_v2(receipt):
    """No member took the v2 observer path: no Rust private-overlay
    observer group or Plumtree carrier, no native policy that puts observers
    into the private overlay, and no Rust session built as protocol 2."""
    if receipt["language"] == "rust":
        return (
            receipt["v2_observer_groups"] == 0
            and receipt["plumtree_publications"] == 0
            and receipt["plumtree_deliveries"] == 0
            and all(
                not s["observers_in_private_overlay"] and not s["plumtree"]
                and s["protocol_version"] != 2
                for s in receipt["sessions"].values()
            )
        )
    return all(not p["observers_in_private_overlay"] for p in receipt["observer_policies"])


def _rust_sessions_match(receipt, version):
    sessions = receipt["sessions"].values()
    return bool(sessions) and all(
        s["protocol_version"] == version
        and s["block_sync"] == (version == 1)
        and s["block_sync_overlay"] == (version == 1)
        for s in sessions
    )


def _native_policy_matches(receipt, version):
    policies = receipt["observer_policies"]
    return bool(policies) and all(
        p["enable_block_sync"] == (version == 1) for p in policies
    )


def missing(receipts, plan, cpp_count):
    """What the declared case still lacks, as a list of reasons; empty when
    the receipts are complete. Every member must have built its sessions on
    the declared protocol and never on the v2 observer path."""
    version = plan["protocol_version"]
    reasons = []
    rust = [r for r in receipts.values() if r["language"] == "rust"]
    native = [r for r in receipts.values() if r["language"] == "cpp"]
    if not rust or len(native) != cpp_count:
        reasons.append("receipts of every Rust and native member are required")
    for receipt in receipts.values():
        if not _never_v2(receipt):
            reasons.append(f"member {receipt['member']} took the v2 observer path")
    for receipt in rust:
        if not _rust_sessions_match(receipt, version):
            reasons.append(f"Rust {receipt['member']} sessions are not all protocol {version}")
    for receipt in native:
        if not _native_policy_matches(receipt, version):
            reasons.append(f"native {receipt['member']} observer policy is not protocol {version}")
    if version == 0:
        for receipt in rust:
            if receipt["block_sync_observers"] or receipt["block_sync_stats"]:
                reasons.append(f"Rust {receipt['member']} joined a block-sync overlay")
        for receipt in native:
            if receipt["observer_groups"] or receipt["block_sync_traffic"]:
                reasons.append(f"native {receipt['member']} joined an observer path")
        return reasons
    need = plan["min_observed_workchain_blocks"]
    # A Rust block-sync observer cached natively created candidates, and a
    # native block-sync observer received Rust-led candidates: each
    # direction of the overlay between the implementations.
    if not any(
        r["block_sync_observers"]
        and sum(1 for b in r["observed_blocks"] if b["native_creator"]) >= need
        for r in rust
    ):
        reasons.append("no Rust block-sync observer cached natively created candidates")
    if not any(
        r["observer_groups"] and r.get("observer_sessions")
        and any(s["rust_led_blocks"] >= need for s in r["observer_sessions"].values())
        for r in native
    ):
        reasons.append("no native block-sync observer accepted Rust-led blocks")
    if not any(
        s["role"] == "validator" and s["sent"] > 0 and s["recv"] > 0
        for r in rust for s in r["block_sync_stats"]
    ):
        reasons.append("no Rust committee member both sent and received block-sync candidates")
    if not any(
        any(t["in_bytes"] > 0 for t in r["block_sync_traffic"].values()) for r in native
    ):
        reasons.append("no native member received block-sync overlay traffic")
    return reasons
