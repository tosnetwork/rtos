"""Unequal weights, a high-weight minority and empty candidate chains on one mixed committee.

Three native and three Rust validators share one masterchain session with the
weights 8/6/6/6/4/30 (total 60, weighted quorum 40). Rust member 5 alone holds
half the weight, so no quorum exists without it, while it and the two native
members 0 and 1 hold a quorum (44) with only three of six signers, fewer than
two thirds by count. The fixture:

- pauses members 2, 3 and 4 (one native, two Rust) and requires fresh
  authenticated final certificates, served by the native member 0 and by the
  live Rust members, whose signers are exactly 0, 1 and 5 at weight 44;
- pauses the high-weight member alone: the five live members are a majority
  by count but hold 30 of 60, so finality must hold for the observation
  window and then recover with the member's fresh signature;
- delays every loopback packet so that finalization trails the leaders, who
  then propose empty candidates. Each native node's received candidates and
  certificates, and each Rust member's own Notarize votes, are joined to the
  verified session order: native nodes must notarize empty candidates proposed
  by Rust leaders, every Rust member must notarize empty candidates proposed by
  native leaders, every empty candidate must reference the block its parent
  resolves to, an ordinary candidate built on an empty parent must continue
  from that block and be finalized, and empty candidates must chain.

Every verified final weight must be the weighted sum of distinct signers;
every native certificate must hold the weighted quorum and therefore include
the high-weight member, and native certificates with fewer than two thirds of
the signers by count must exist.
"""

import asyncio
import base64
import hashlib
import json
import os
import re
import signal
import time
from pathlib import Path

from mixed_matrix import (
    child_checked,
    cpp_block,
    cpp_certificate,
    digest,
    identity,
    native_state,
    rpc,
    write,
)
from network_faults import require_namespace
from quorum_profile import (
    check_committee_weights,
    matrix_committee_size,
    matrix_weights,
    quorum_threshold,
)
from role_matrix_fixture import (
    ANSI,
    impair_loopback,
    native_certificates,
    native_time,
    restore_loopback,
    schedule_entries,
    session_orders,
)

WEIGHTED_GROUP_WEIGHTS = {0: 8, 1: 6, 2: 6, 3: 6, 4: 4, 5: 30}
WEIGHTED_GROUP_PLAN = {
    "high_weight_member": 5,
    "minority_live": [0, 1, 5],
    "minority_min_certificates": 3,
    "majority_pause": [5],
    "settle_seconds": 4,
    "observe_seconds": 12,
    "recovery_seconds": 120,
    "empty_delay_ms": 150,
    "empty_seconds": 30,
    "phase_budget_seconds": 900,
}
NATIVE_CANDIDATE = re.compile(
    r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\]\[BusRuntime\.h:\d+\]"
    r"\[!valgroup\(-1,8000000000000000\)\.(\d+)\.[A-Za-z]+\]\s+Published event "
    r"\S+CandidateReceived@\S+\{candidate=Candidate\{id=\{(\d+), ([A-Za-z0-9+/=]+), [^}]*\}, "
    r"parent=(?:\{(\d+), ([A-Za-z0-9+/=]+), [^}]*\}|[^,]*), leader=validator (\d+), "
    r"block=(?:BlockCandidate\{id=(\(-1,8000000000000000,\d+\):[0-9A-F]{64}:[0-9A-F]{64}),"
    r"|(\(-1,8000000000000000,\d+\):[0-9A-F]{64}:[0-9A-F]{64}) \(referenced\))",
    re.MULTILINE,
)
NATIVE_EMPTY = re.compile(
    r"\[!valgroup\(-1,8000000000000000\)\.(\d+)\.BlockProducer\]\s+"
    r"Generating an empty block for slot (\d+)",
    re.MULTILINE,
)
NATIVE_CERTIFICATE_ID = re.compile(
    r"\[!valgroup\(-1,8000000000000000\)\.(\d+)\.SimplexPool\]\s+Obtained certificate for "
    r"(NotarizeVote|FinalizeVote)\{id=\{(\d+), ([A-Za-z0-9+/=]+), [^}]*\}\}: ([V.]+)\s*$",
    re.MULTILINE,
)
RUST_NOTARIZE = re.compile(
    r"Session ([0-9a-f]{64}) broadcast_vote: Notarize\(NotarizeVote \{ slot: s(\d+), "
    r"block_hash: ([0-9a-f]{64}) \}\)",
    re.MULTILINE,
)
# Own empty candidates: behind finality, or a filler for a collation that overran
# its slot (logged with the session prefix).
RUST_EMPTY = re.compile(
    r"Session ([0-9a-f]{8,64}) (?:invoke_collation: generating EMPTY block for slot s?(\d+)"
    r"|emit_slot_filler: real collation \(request_id=\d+, dispatched slot s?\d+\) "
    r"overran slot s?(\d+))",
    re.MULTILINE,
)


def weighted_group_plan(profile, cpp_count):
    plan = profile.get("weighted_group")
    if plan is None:
        return None
    count = matrix_committee_size(profile, cpp_count)
    if count != 6 or cpp_count != 3:
        raise ValueError(
            "Weighted group requires six members: three native and three Rust"
        )
    weights = matrix_weights(profile, cpp_count)
    if weights != WEIGHTED_GROUP_WEIGHTS:
        raise ValueError("Weighted group requires the declared 8/6/6/6/4/30 weights")
    if type(plan) is not dict or set(plan) != set(WEIGHTED_GROUP_PLAN):
        raise ValueError("Weighted group requires the complete declared plan")
    for key, value in WEIGHTED_GROUP_PLAN.items():
        actual = plan[key]
        if isinstance(value, list):
            if type(actual) is not list or any(type(i) is not int for i in actual):
                raise ValueError(
                    "Weighted group lists must be explicit integer members"
                )
        elif type(actual) is not int:
            raise ValueError("Weighted group values must be explicit integers")
        if actual != value:
            raise ValueError("Weighted group differs from the declared case")
    if any(
        profile.get(key) is not None
        for key in [
            "threshold_fault",
            "observer_budget",
            "weighted_quorum_pause",
            "initial_probe_pause",
            "private_observer",
            "role_matrix",
            "adversary_matrix",
        ]
    ):
        raise ValueError("Weighted group must be a separate declared case")
    total = sum(weights.values())
    quorum = quorum_threshold(total)
    high = plan["high_weight_member"]
    live = plan["minority_live"]
    if high < cpp_count or high not in live:
        raise ValueError("The high-weight member must be a live Rust member")
    if total - weights[high] >= quorum:
        raise ValueError("No quorum may exist without the high-weight member")
    if sum(weights[i] for i in live) < quorum or 3 * len(live) >= 2 * count:
        raise ValueError(
            "The minority must hold the weighted quorum with fewer than two thirds by count"
        )
    if any(sum(weights[j] for j in live if j != i) >= quorum for i in live):
        raise ValueError("Every live minority member must be necessary for its quorum")
    if not any(i < cpp_count for i in live) or 0 not in live:
        raise ValueError("Native member zero stays live as the certificate source")
    paused = plan["majority_pause"]
    if (
        paused != [high]
        or total - weights[high] >= quorum
        or 3 * (count - 1) < 2 * count
    ):
        raise ValueError(
            "The low-weight majority must hold two thirds by count but not the weighted quorum"
        )
    return {
        key: value.copy() if isinstance(value, list) else value
        for key, value in WEIGHTED_GROUP_PLAN.items()
    }


def require_minority_certificate(entry, live, weights):
    """A final certificate formed while only the minority ran: exactly its members."""
    expected = sum(weights[i] for i in live)
    if entry["signers"] != sorted(live) or entry["verified_weight"] != expected:
        raise RuntimeError(
            f"MC{entry['seqno']} final certificate during the minority phase is not "
            f"exactly the live minority at weight {expected}"
        )


def block_seqno(block):
    return int(block.split(",")[2].split(")")[0])


def native_candidates(text):
    """Masterchain candidates one native node received, with parent and referenced block."""
    rows = []
    for match in NATIVE_CANDIDATE.finditer(ANSI.sub("", text)):
        (stamp, cc, slot, candidate, parent_slot, parent_hash, leader, full, empty) = (
            match.groups()
        )
        rows.append(
            {
                "time": stamp,
                "catchain_seqno": int(cc),
                "slot": int(slot),
                "hash": base64.b64decode(candidate).hex(),
                "parent": None
                if parent_slot is None
                else [int(parent_slot), base64.b64decode(parent_hash).hex()],
                "leader_index": int(leader),
                "kind": "ordinary" if full else "empty",
                "block": full or empty,
            }
        )
    return rows


def native_generated_empties(text):
    return sorted(
        {(int(cc), int(slot)) for cc, slot in NATIVE_EMPTY.findall(ANSI.sub("", text))}
    )


def native_certificate_ids(text):
    rows = []
    for cc, kind, slot, candidate, bitmap in NATIVE_CERTIFICATE_ID.findall(
        ANSI.sub("", text)
    ):
        rows.append(
            {
                "catchain_seqno": int(cc),
                "kind": "notarize" if kind == "NotarizeVote" else "finalize",
                "slot": int(slot),
                "hash": base64.b64decode(candidate).hex(),
                "signers": [i for i, mark in enumerate(bitmap) if mark == "V"],
            }
        )
    return rows


def rust_notarizations(text):
    return {(s, int(slot), h) for s, slot, h in RUST_NOTARIZE.findall(text)}


def rust_generated_empties(text):
    return sorted(
        {(s[:8], int(lag or filler)) for s, lag, filler in RUST_EMPTY.findall(text)}
    )


def merged_candidates(views):
    """One candidate table across native nodes; every node must report the same candidate."""
    merged = {}
    for rows in views.values():
        for row in rows:
            key = (row["catchain_seqno"], row["slot"], row["hash"])
            value = {k: row[k] for k in ("parent", "leader_index", "kind", "block")}
            if merged.setdefault(key, value) != value:
                raise RuntimeError(
                    f"Native nodes disagree on candidate slot {row['slot']} of session "
                    f"{row['catchain_seqno']}"
                )
    return merged


def analyze_empty_chain(
    candidate_views,
    certificate_views,
    rust_votes,
    rust_empties,
    native_empties,
    orders,
    entries,
    cpp_count,
    spw,
):
    """Join empty candidates, their parents and their votes across both implementations."""
    candidates = merged_candidates(candidate_views)
    sessions = {
        cc: (base64.b64decode(session).hex(), order)
        for cc, (session, order) in orders.items()
    }
    notarized = {}
    finalized = {}
    for name, rows in certificate_views.items():
        for row in rows:
            if row["catchain_seqno"] not in sessions:
                continue
            order = sessions[row["catchain_seqno"]][1]
            key = (row["catchain_seqno"], row["slot"], row["hash"])
            signers = sorted(order[i] for i in row["signers"])
            target = notarized if row["kind"] == "notarize" else finalized
            target.setdefault(key, {})[name] = signers
    authenticated = {
        (e["catchain_seqno"], e["slot"], e["candidate_hash"]): e for e in entries
    }
    empties = []
    built_on_empty = []
    for key, cand in sorted(candidates.items()):
        cc, slot, candidate_hash = key
        if cc not in sessions:
            continue
        session_hex, order = sessions[cc]
        leader = order[cand["leader_index"]]
        if order[slot // spw % len(order)] != leader:
            raise RuntimeError(
                f"Candidate slot {slot} of session {cc} names an off-schedule leader"
            )
        parent = None
        if cand["parent"] is not None:
            parent = candidates.get((cc, cand["parent"][0], cand["parent"][1]))
        if cand["kind"] == "empty":
            if cand["parent"] is None:
                raise RuntimeError("An empty candidate has no parent")
            if parent is not None and parent["block"] != cand["block"]:
                raise RuntimeError(
                    f"Empty candidate slot {slot} references a block its parent does not resolve to"
                )
            empties.append(
                {
                    "catchain_seqno": cc,
                    "slot": slot,
                    "hash": candidate_hash,
                    "leader": leader,
                    "leader_language": "cpp" if leader < cpp_count else "rust",
                    "parent": cand["parent"],
                    "parent_kind": None if parent is None else parent["kind"],
                    "block": cand["block"],
                    "native_notarized": notarized.get(key, {}),
                    "native_finalized": finalized.get(key, {}),
                    "rust_notarized_by": sorted(
                        member
                        for member, votes in rust_votes.items()
                        if (session_hex, slot, candidate_hash) in votes
                    ),
                    "authenticated_final": key in authenticated,
                }
            )
        elif parent is not None and parent["kind"] == "empty":
            if block_seqno(cand["block"]) != block_seqno(parent["block"]) + 1:
                raise RuntimeError(
                    f"Ordinary candidate slot {slot} on an empty parent does not continue "
                    "from the block the parent references"
                )
            built_on_empty.append(
                {
                    "catchain_seqno": cc,
                    "slot": slot,
                    "hash": candidate_hash,
                    "leader": leader,
                    "leader_language": "cpp" if leader < cpp_count else "rust",
                    "parent": cand["parent"],
                    "block": cand["block"],
                    "native_finalized": finalized.get(key, {}),
                    "authenticated_final": key in authenticated,
                }
            )
    rust_members = sorted(rust_votes)
    rust_led = [
        e
        for e in empties
        if e["leader_language"] == "rust"
        and any(
            any(signer < cpp_count for signer in signers)
            for signers in e["native_notarized"].values()
        )
    ]
    cpp_led = {
        member: [
            e
            for e in empties
            if e["leader_language"] == "cpp" and member in e["rust_notarized_by"]
        ]
        for member in rust_members
    }
    chains = [e for e in empties if e["parent_kind"] == "empty"]
    continued = [
        c for c in built_on_empty if c["native_finalized"] or c["authenticated_final"]
    ]
    missing = []
    if not rust_led:
        missing.append("rust_led_empty_notarized_by_native")
    for member, rows in cpp_led.items():
        if not rows:
            missing.append(f"cpp_led_empty_notarized_by_rust_{member}")
    if not chains:
        missing.append("empty_parent_of_empty")
    if not continued:
        missing.append("finalized_ordinary_on_empty_parent")
    # Own masterchain empty candidates each Rust leader logged, against what the
    # native nodes received from that leader.
    received = {(e["catchain_seqno"], e["slot"], e["leader"]) for e in empties}
    by_prefix = {hexid[:8]: cc for cc, (hexid, _) in sessions.items()}
    rust_mc_empties = {}
    for member, items in rust_empties.items():
        own = [(by_prefix[p], slot) for p, slot in items if p in by_prefix]
        rust_mc_empties[str(member)] = {
            "generated": len(own),
            "received_by_native": sum(
                (cc, slot, member) in received for cc, slot in own
            ),
        }
    receipt = {
        "rust_generated_masterchain_empties": rust_mc_empties,
        "empty_candidates": empties,
        "ordinary_on_empty_parent": built_on_empty,
        "rust_led_empties_notarized_by_native": len(rust_led),
        "cpp_led_empties_notarized_by_rust": {
            str(member): len(rows) for member, rows in cpp_led.items()
        },
        "empty_chains": len(chains),
        "finalized_ordinary_on_empty_parent": len(continued),
        "native_generated_empties": {
            name: [list(item) for item in items]
            for name, items in native_empties.items()
        },
        "rust_generated_empties": {
            str(member): [list(item) for item in items]
            for member, items in rust_empties.items()
        },
        "candidates_resolved": len(candidates),
    }
    return receipt, missing


def weighted_native_certificates(native_views, orders, weights, high, count):
    """Every native certificate holds the weighted quorum, never a count."""
    quorum = quorum_threshold(sum(weights.values()))
    below_count = {}
    for name, rows in native_views.items():
        below_count[name] = 0
        for row in rows:
            if row["catchain_seqno"] not in orders:
                continue
            order = orders[row["catchain_seqno"]][1]
            if row["width"] != len(order):
                raise RuntimeError(
                    "Native certificate width differs from the verified session"
                )
            signers = [order[i] for i in row["signers"]]
            if len(set(signers)) != len(signers):
                raise RuntimeError("A native certificate repeats a signer")
            if sum(weights[i] for i in signers) < quorum or high not in signers:
                raise RuntimeError(
                    "A native certificate lacks the weighted quorum or the high-weight member"
                )
            if 3 * len(signers) < 2 * count:
                below_count[name] += 1
    return below_count


async def exercise_weighted_group(
    args,
    root,
    nodes,
    cpp_nodes,
    endpoints,
    lite_configs,
    rust_nodes,
    zero,
    genesis_boc,
    artifacts,
    profile,
):
    namespace = require_namespace()
    plan = weighted_group_plan(profile, args.cpp_count)
    count = matrix_committee_size(profile, args.cpp_count)
    weights = matrix_weights(profile, args.cpp_count)
    spw = profile["consensus"]["slots_per_leader_window"]
    total = sum(weights.values())
    quorum = quorum_threshold(total)
    high = plan["high_weight_member"]
    directory = root / "weighted-group"
    directory.mkdir()
    rust = {n["index"]: n for n in rust_nodes}
    member_id = lambda i: base64.b64encode(
        hashlib.sha256(f"n6-validator-id-{i}".encode()).digest()
    ).decode()
    member_of = {member_id(i): i for i in range(count)}
    processes = {}
    for i, node in enumerate(nodes):
        pid = rust[i]["process"].pid if i in rust else node.process_id
        processes[str(i)] = {
            "pid": pid,
            "start_ticks": Path(f"/proc/{pid}/stat").read_text().split()[21],
        }
    started = time.monotonic()
    deadline = started + plan["phase_budget_seconds"]
    receipt = {
        "phase": "starting",
        "plan": plan,
        "namespace": namespace,
        "processes": processes,
        "weights": weights,
        "total_weight": total,
        "quorum_weight": quorum,
        "count_two_thirds": -(-2 * count // 3),
        "slots_per_leader_window": spw,
        "same_processes": True,
        "manual_database_repair": False,
    }
    stopped = set()
    histories = [{} for _ in nodes]
    entries = []

    def save():
        write(directory / "receipt.json", receipt)

    def budget():
        if time.monotonic() >= deadline:
            raise TimeoutError("Weighted group exceeded its declared phase budget")

    def audit():
        states = {}
        for i, item in processes.items():
            path = Path(f"/proc/{item['pid']}/stat")
            if not path.exists():
                raise RuntimeError("Original validator process disappeared")
            stat = path.read_text().split()
            if stat[21] != item["start_ticks"] or stat[2] == "Z":
                raise RuntimeError("Original validator process changed or exited")
            states[i] = stat[2]
            if int(i) in stopped and stat[2] not in ("T", "t"):
                raise RuntimeError("An owned paused validator resumed unexpectedly")
        return states

    async def pause(indices):
        audit()
        for i in indices:
            os.kill(processes[str(i)]["pid"], signal.SIGSTOP)
            stopped.add(i)
        until = min(deadline, time.monotonic() + 1)
        while any(
            Path(f"/proc/{processes[str(i)]['pid']}/stat").read_text().split()[2]
            not in ("T", "t")
            for i in indices
        ):
            if time.monotonic() >= until:
                raise TimeoutError("Owned validator did not stop")
            await asyncio.sleep(0.01)
        return audit()

    def resume(indices):
        for i in indices:
            item = processes[str(i)]
            path = Path(f"/proc/{item['pid']}/stat")
            if path.exists() and path.read_text().split()[21] == item["start_ticks"]:
                os.kill(item["pid"], signal.SIGCONT)
            stopped.discard(i)
        return time.time()

    async def common(indices, floor):
        while True:
            budget()
            audit()
            values = await asyncio.gather(
                *(
                    asyncio.to_thread(rpc, endpoints[i], "getMasterchainInfo")
                    for i in indices
                ),
                return_exceptions=True,
            )
            for i, value in zip(indices, values):
                if isinstance(value, BaseException):
                    continue
                if identity(value["init"]) != identity(zero):
                    raise RuntimeError("Endpoint changed Genesis")
                histories[i][identity(value["last"])] = value
                if len(histories[i]) > 512:
                    del histories[i][next(iter(histories[i]))]
            keys = [
                key
                for key in set.intersection(*(set(histories[i]) for i in indices))
                if key[2] > floor
            ]
            if keys:
                key = max(keys, key=lambda key: key[2])
                infos = {i: histories[i][key] for i in indices}
                if len({info["state_root_hash"] for info in infos.values()}) != 1:
                    raise RuntimeError("Applied states differ across live endpoints")
                return infos
            await asyncio.sleep(0.2)

    async def rust_certificates(seqno, indices):
        """Final certificates the live Rust members serve for the same block."""
        live = [i for i in indices if i in rust]
        values = await asyncio.gather(
            *(
                asyncio.to_thread(
                    rpc, endpoints[i], "getMasterchainBlockSignatures", {"seqno": seqno}
                )
                for i in live
            ),
            return_exceptions=True,
        )
        return [
            {"kind": "rpc", "name": f"rust-{i}", "value": value}
            for i, value in zip(live, values)
            if not isinstance(value, BaseException)
        ]

    async def check(infos, label):
        budget()
        target = directory / label
        target.mkdir()
        block_id = infos[0]["last"]
        proof = await cpp_certificate(
            args.snapshot, cpp_nodes[0], zero, block_id, target
        )
        sample = {
            "zerostate": zero,
            "reference": infos[0],
            "comparison": infos[next(i for i in infos if i != 0)],
            "all_references": {str(i): v for i, v in infos.items()},
            "block": await cpp_block(args.snapshot, cpp_nodes[0], block_id, target),
            "masterchain_state": await native_state(
                args.snapshot, lite_configs[0], "0", block_id, target / "mc-state"
            ),
            "certificates": [proof]
            + await rust_certificates(block_id["seqno"], list(infos)),
            "governing_zerostate_boc": genesis_boc,
        }
        write(target / "sample.json", sample)
        await child_checked(
            [args.block_checker, target / "sample.json", target / "checked.json"],
            target / "checker.log",
        )
        checked = json.loads((target / "checked.json").read_text())
        check_committee_weights(checked, weights, member_id)
        found = schedule_entries(checked, member_of, spw)
        for entry in found:
            entry["sample"] = label
            if high not in entry["signers"]:
                raise RuntimeError(
                    "A verified final certificate lacks the high-weight member"
                )
        entries.extend(found)
        return checked, found

    async def await_signers(members, since, floor, label):
        """Each resumed member signs a fresh authenticated final certificate."""
        signed = {}
        until = min(deadline, time.monotonic() + plan["recovery_seconds"])
        while set(signed) != {str(member) for member in members}:
            if time.monotonic() >= until:
                raise TimeoutError(f"Members {members} did not sign again after resume")
            infos = await common(list(range(count)), floor)
            floor = infos[0]["last"]["seqno"]
            checked, found = await check(infos, f"{label}-{floor}")
            if checked["gen_utime"] <= since:
                continue
            for e in found:
                for member in members:
                    if member in e["signers"]:
                        signed.setdefault(str(member), e)
        return signed, floor

    async def await_leaders(since, floor, label):
        """Every member leads a fresh authenticated ordinary block."""
        leaders = {}
        until = min(deadline, time.monotonic() + plan["recovery_seconds"])
        while len(leaders) != count:
            if time.monotonic() >= until:
                raise TimeoutError("The committee did not resume full leader rotation")
            infos = await common(list(range(count)), floor)
            floor = infos[0]["last"]["seqno"]
            checked, found = await check(infos, f"{label}-{floor}")
            if checked["gen_utime"] <= since:
                continue
            for e in found:
                if e["candidate_kind"] == "ordinary":
                    leaders.setdefault(str(e["creator_member"]), e)
        return leaders, floor

    save()
    floor = 0
    try:
        infos = await common(list(range(count)), floor)
        floor = infos[0]["last"]["seqno"]
        await check(infos, f"healthy-{floor}")

        # A high-weight minority finalizes with fewer than two thirds by count.
        live = plan["minority_live"]
        paused = [i for i in range(count) if i not in live]
        minority = {
            "live_members": live,
            "paused_members": paused,
            "live_weight": sum(weights[i] for i in live),
            "live_count": len(live),
        }
        minority["stop_states"] = await pause(paused)
        minority["paused_at_unix"] = time.time()
        minority["paused_at_native"] = native_time(minority["paused_at_unix"])
        end = time.monotonic() + plan["observe_seconds"]
        fresh = []
        rust_served = []
        while time.monotonic() < end or len(fresh) < plan["minority_min_certificates"]:
            if time.monotonic() >= end + plan["recovery_seconds"]:
                raise TimeoutError("The high-weight minority did not finalize")
            infos = await common(live, floor)
            floor = infos[0]["last"]["seqno"]
            checked, found = await check(infos, f"minority-{floor}")
            if checked["gen_utime"] <= minority["paused_at_unix"]:
                continue
            for e in found:
                require_minority_certificate(e, live, weights)
                if e["certificate_source"] != "cpp-0":
                    rust_served.append(e)
            fresh.extend(e for e in found if e["certificate_source"] == "cpp-0")
        if not rust_served:
            raise RuntimeError(
                "No Rust member served a minority final certificate for a fresh block"
            )
        minority["finalized"] = fresh
        minority["rust_served"] = rust_served
        minority["resumed_at_unix"] = resume(paused)
        minority["resumed_at_native"] = native_time(minority["resumed_at_unix"])
        minority["signed_again"], floor = await await_signers(
            paused, minority["resumed_at_unix"], floor, "minority-back"
        )
        receipt["minority"] = minority
        save()

        # A low-weight majority by count cannot finalize without the high-weight member.
        standstill = {"members": plan["majority_pause"]}
        live = [i for i in range(count) if i not in plan["majority_pause"]]
        standstill.update(
            live_members=live,
            live_weight=sum(weights[i] for i in live),
            live_count=len(live),
        )
        last_slot = max(e["slot"] for e in entries)
        standstill["stop_states"] = await pause(plan["majority_pause"])
        standstill["paused_at_unix"] = time.time()
        standstill["paused_at_native"] = native_time(standstill["paused_at_unix"])
        settle = time.monotonic() + plan["settle_seconds"]
        while time.monotonic() < settle:
            budget()
            audit()
            await asyncio.sleep(0.1)
        heads = {}
        observation_started = time.monotonic()
        observations = 0
        while time.monotonic() < observation_started + plan["observe_seconds"]:
            budget()
            values = await asyncio.gather(
                *(
                    asyncio.to_thread(rpc, endpoints[i], "getMasterchainInfo")
                    for i in live
                )
            )
            for i, value in zip(live, values):
                heads.setdefault(i, value)
                if identity(value["last"]) != identity(heads[i]["last"]):
                    raise RuntimeError(
                        "A low-weight majority advanced the finalized head"
                    )
            if len({identity(v["last"]) for v in heads.values()}) != 1:
                raise RuntimeError("Low-weight majority members disagree on the head")
            observations += 1
            audit()
            await asyncio.sleep(0.2)
        standstill.update(
            observations=observations,
            observation_seconds=time.monotonic() - observation_started,
            held_head=heads[live[0]]["last"],
        )
        standstill["resumed_at_unix"] = resume(plan["majority_pause"])
        standstill["resumed_at_native"] = native_time(standstill["resumed_at_unix"])
        floor = heads[live[0]]["last"]["seqno"]
        standstill["signed_again"], floor = await await_signers(
            plan["majority_pause"],
            standstill["resumed_at_unix"],
            floor,
            "majority-back",
        )
        first = min(
            e["slot"]
            for e in entries
            if e["sample"].startswith("majority-back")
            and e["gen_utime"] > standstill["resumed_at_unix"]
        )
        standstill.update(last_slot_before=last_slot, first_slot_after=first)
        if first <= last_slot:
            raise RuntimeError("Recovered finality did not move past the held slots")
        receipt["standstill"] = standstill
        save()

        # Finality trails the leaders under a loopback delay; they propose empty candidates.
        delay = {
            "delay_ms": plan["empty_delay_ms"],
            "netem": ["delay", f"{plan['empty_delay_ms']}ms"],
            "commands": [],
            "seqno_before": floor,
        }
        receipt["empty_delay"] = delay
        owned = await impair_loopback(delay, "delay", {"delay": delay["netem"]})
        try:
            delay["armed_at_unix"] = time.time()
            delay["armed_at_native"] = native_time(delay["armed_at_unix"])
            end = time.monotonic() + plan["empty_seconds"]
            delay["finalized_while_delayed"] = []
            while time.monotonic() < end:
                try:
                    infos = await asyncio.wait_for(
                        common(list(range(count)), floor), end - time.monotonic()
                    )
                except TimeoutError:
                    break
                floor = infos[0]["last"]["seqno"]
                checked, found = await check(infos, f"delay-{floor}")
                if checked["gen_utime"] > delay["armed_at_unix"]:
                    delay["finalized_while_delayed"].extend(found)
        finally:
            delay["statistics"] = await restore_loopback(delay, owned)
            delay["restored_at_unix"] = time.time()
            delay["restored_at_native"] = native_time(delay["restored_at_unix"])
        if delay["statistics"]["packets"] == 0:
            raise RuntimeError("The loopback delay carried no validator traffic")
        if not delay["finalized_while_delayed"]:
            raise RuntimeError("No authenticated finality under the loopback delay")
        delay["leaders_after_restore"], floor = await await_leaders(
            delay["restored_at_unix"], floor, "delay-back"
        )
        save()
    finally:
        resume(sorted(stopped))
        receipt["all_resumed_at_unix"] = time.time()
        save()
    audit()
    for path in sorted((root / "checks").glob("*/checked.json")):
        found = schedule_entries(json.loads(path.read_text()), member_of, spw)
        for entry in found:
            entry["sample"] = str(path.parent.relative_to(root))
            if high not in entry["signers"]:
                raise RuntimeError(
                    "A verified final certificate lacks the high-weight member"
                )
        entries.extend(found)
    orders = session_orders(entries)
    native_texts = {
        f"cpp-{i}": (Path(node._directory) / "log").read_text(errors="replace")
        for i, node in enumerate(cpp_nodes)
    }
    rust_texts = {
        i: (rust[i]["directory"] / "node.log").read_text(errors="replace") for i in rust
    }
    native_views = {
        name: native_certificates(text) for name, text in native_texts.items()
    }
    below_count = weighted_native_certificates(
        native_views, orders, weights, high, count
    )
    receipt["native_certificates_below_count_two_thirds"] = below_count
    missing = [
        f"{name}:below_count_certificate" for name, n in below_count.items() if n == 0
    ]
    empty, empty_missing = analyze_empty_chain(
        {name: native_candidates(text) for name, text in native_texts.items()},
        {name: native_certificate_ids(text) for name, text in native_texts.items()},
        {i: rust_notarizations(text) for i, text in rust_texts.items()},
        {i: rust_generated_empties(text) for i, text in rust_texts.items()},
        {name: native_generated_empties(text) for name, text in native_texts.items()},
        orders,
        entries,
        args.cpp_count,
        spw,
    )
    receipt["empty_chain"] = empty
    missing += empty_missing
    receipt.update(
        missing=missing,
        schedule_checked_certificates=len(entries),
        session_orders={
            str(cc): {"session_id": s, "order": o} for cc, (s, o) in orders.items()
        },
    )
    write(directory / "schedule.json", entries)
    if missing:
        save()
        raise RuntimeError(f"Weighted group evidence is missing: {missing}")
    if any(digest(Path(name)) != expected for name, expected in artifacts.items()):
        raise RuntimeError("Weighted group artifact changed during validation")
    receipt.update(
        phase="completed",
        elapsed_seconds=time.monotonic() - started,
        completed_at_unix=time.time(),
    )
    save()
    return receipt
