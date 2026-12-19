"""Mixed leader schedule and Notarize/Finalize/Skip role matrix on one committee.

Two native and two Rust validators with unequal weights share one masterchain
session. Every authenticated finalized block is checked against the leader
schedule computed from its verified session order. Each native node's own
certificate log and each Rust node's own vote broadcasts are then joined to the
same session order, so every member must be observed as leader and as a
Notarize, Finalize and Skip signer. Two bounded leader stalls (one native, one
Rust) require the survivors to skip the stalled leader's whole window and keep
finalizing; a below-quorum standstill must hold finality and then recover with
fresh authenticated blocks from every leader after the paused members resume.
Whole-loopback delay, duplication and reordering follow: duplicated and
reordered carriers must keep authenticated finality, a delay beyond the
deadlines may only slow it, and every final weight must be the weighted sum of
distinct signers.
"""

import asyncio
import base64
import hashlib
import json
import os
import re
import signal
import subprocess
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

ROLE_MATRIX_WEIGHTS = {0: 20, 1: 30, 2: 25, 3: 15}
ROLE_MATRIX_PLAN = {
    "stall_members": [1, 2],
    "standstill_members": [1, 2],
    "settle_seconds": 4,
    "observe_seconds": 12,
    "recovery_seconds": 120,
    "phase_budget_seconds": 600,
    "loopback_impairments": ["delay", "duplicate", "reorder"],
}
# Every packet on the fixture's own loopback: a deadline-exceeding delay, a
# duplicate of every packet, and reordering behind a 100 ms delay.
LOOPBACK_MODES = {
    "delay": ["delay", "300ms"],
    "duplicate": ["duplicate", "100%"],
    "reorder": ["delay", "100ms", "reorder", "50%", "gap", "3"],
}
VOTE_KINDS = ("notarize", "finalize", "skip")
ANSI = re.compile(r"\x1b\[[0-9;]*m")
NATIVE_CERTIFICATE = re.compile(
    r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\]\[pool\.cpp:\d+\]"
    r"\[!valgroup\(-1,8000000000000000\)\.(\d+)\.SimplexPool\]\s+Obtained certificate for "
    r"(?:(NotarizeVote|FinalizeVote)\{id=\{(\d+), ([A-Za-z0-9+/=]+), [^}]*\}\}"
    r"|SkipVote\{slot=(\d+)\}): ([V.]+)\s*$",
    re.MULTILINE,
)
NATIVE_GROUP = re.compile(
    r"\[!valgroup\(-1,8000000000000000\)\.(\d+)\.SimplexPool\]\s+Validator group started\. "
    r"We are validator (\d+) at \S+ with weight (\d+) out of (\d+)",
    re.MULTILINE,
)
RUST_VOTE = re.compile(
    r"Session ([0-9a-f]{64}) broadcast_vote: (Notarize|Finalize|Skip)\((?:Notarize|Finalize|Skip)Vote"
    r" \{ slot: s(\d+)\b",
    re.MULTILINE,
)


def role_matrix_plan(profile, cpp_count):
    plan = profile.get("role_matrix")
    if plan is None:
        return None
    if matrix_committee_size(profile, cpp_count) != 4 or cpp_count != 2:
        raise ValueError("Role matrix requires four members: two native and two Rust")
    if matrix_weights(profile, cpp_count) != ROLE_MATRIX_WEIGHTS:
        raise ValueError(
            "Role matrix requires the declared unequal 20/30/25/15 weights"
        )
    if type(plan) is not dict or set(plan) != set(ROLE_MATRIX_PLAN):
        raise ValueError("Role matrix requires the complete declared plan")
    for key, value in ROLE_MATRIX_PLAN.items():
        actual = plan[key]
        if isinstance(value, list):
            if type(actual) is not list or any(
                type(i) is not type(value[0]) for i in actual
            ):
                raise ValueError("Role matrix lists must be explicit typed entries")
        elif type(actual) is not int:
            raise ValueError("Role matrix timing must be explicit integer seconds")
        if actual != value:
            raise ValueError("Role matrix differs from the declared case")
    if any(
        profile.get(key) is not None
        for key in [
            "threshold_fault",
            "observer_budget",
            "weighted_quorum_pause",
            "initial_probe_pause",
            "private_observer",
        ]
    ):
        raise ValueError("Role matrix must be a separate declared case")
    total = sum(ROLE_MATRIX_WEIGHTS.values())
    quorum = quorum_threshold(total)
    cpp_weight = sum(w for i, w in ROLE_MATRIX_WEIGHTS.items() if i < cpp_count)
    if cpp_weight >= quorum or total - cpp_weight >= quorum:
        raise ValueError("Neither implementation may finalize alone")
    for stalled in plan["stall_members"]:
        if total - ROLE_MATRIX_WEIGHTS[stalled] < quorum:
            raise ValueError("A single stalled leader must leave a live quorum")
    if (
        total - sum(ROLE_MATRIX_WEIGHTS[i] for i in plan["standstill_members"])
        >= quorum
    ):
        raise ValueError("The standstill must leave less than a quorum")
    if 0 in plan["stall_members"] or 0 in plan["standstill_members"]:
        raise ValueError("Native member zero stays live as the certificate source")
    return {
        key: value.copy() if isinstance(value, list) else value
        for key, value in ROLE_MATRIX_PLAN.items()
    }


def loopback_command(record, *argv):
    completed = subprocess.run(argv, check=True, capture_output=True, text=True)
    record["commands"].append({"argv": list(argv), "stdout": completed.stdout})
    return completed.stdout


async def impair_loopback(record, mode, modes=LOOPBACK_MODES):
    """Impair every loopback packet inside the fixture's own network namespace."""
    require_namespace()
    if mode not in modes:
        raise ValueError("Loopback impairment must be one declared mode")
    existing = json.loads(
        await asyncio.to_thread(
            loopback_command, record, "tc", "-j", "qdisc", "show", "dev", "lo"
        )
    )
    if any(q["kind"] != "noqueue" for q in existing):
        raise RuntimeError("Unexpected existing loopback qdisc; refusing replacement")
    await asyncio.to_thread(
        loopback_command,
        record,
        *("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "netem"),
        *("limit", "100000", *modes[mode]),
    )
    return True


async def restore_loopback(record, owned):
    """Stop impairing, drain the queued packets, then remove the owned qdisc."""
    if not owned:
        return {"packets": 0, "drops": 0}
    show = lambda: json.loads(
        loopback_command(record, "tc", "-s", "-j", "qdisc", "show", "dev", "lo")
    )
    netem = lambda values: next(
        q for q in values if q["kind"] == "netem" and q["handle"] == "1:"
    )
    totals = netem(await asyncio.to_thread(show))
    await asyncio.to_thread(
        loopback_command,
        record,
        *("tc", "qdisc", "change", "dev", "lo", "root", "handle", "1:", "netem"),
        *("limit", "100000"),
    )
    until = time.monotonic() + 5
    while True:
        current = netem(await asyncio.to_thread(show))
        if current["qlen"] == 0:
            break
        if time.monotonic() >= until:
            raise RuntimeError(
                "Impaired loopback packets did not drain before qdisc removal"
            )
        await asyncio.sleep(0.02)
    await asyncio.to_thread(
        loopback_command,
        record,
        "tc",
        "qdisc",
        "del",
        "dev",
        "lo",
        "root",
        "handle",
        "1:",
    )
    return {
        "packets": totals["packets"],
        "bytes": totals["bytes"],
        "drops": current["drops"],
        "overlimits": current["overlimits"],
    }


def native_time(unix):
    """The native log's local wall-clock form, comparable as text."""
    return (
        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(unix))
        + f".{int(unix % 1 * 1e9):09d}"
    )


def native_certificates(text):
    """Masterchain certificates as one native node aggregated them."""
    rows = []
    for match in NATIVE_CERTIFICATE.finditer(ANSI.sub("", text)):
        stamp, cc, kind, slot, candidate, skip_slot, bitmap = match.groups()
        rows.append(
            {
                "time": stamp,
                "catchain_seqno": int(cc),
                "kind": {
                    "NotarizeVote": "notarize",
                    "FinalizeVote": "finalize",
                    None: "skip",
                }[kind],
                "slot": int(slot if kind else skip_slot),
                "candidate_hash": base64.b64decode(candidate).hex() if kind else None,
                "signers": [i for i, mark in enumerate(bitmap) if mark == "V"],
                "width": len(bitmap),
            }
        )
    return rows


def native_groups(text):
    groups = {}
    for cc, index, weight, total in NATIVE_GROUP.findall(ANSI.sub("", text)):
        entry = {"index": int(index), "weight": int(weight), "total_weight": int(total)}
        if groups.setdefault(int(cc), entry) != entry:
            raise RuntimeError(
                "A native node reported two positions in one masterchain session"
            )
    return groups


def rust_votes(text):
    return [
        {"session_hex": session, "kind": kind.lower(), "slot": int(slot)}
        for session, kind, slot in RUST_VOTE.findall(text)
    ]


def schedule_entries(checked, member_of, slots_per_window):
    """Join each verified final certificate to the leader its slot schedules."""
    entries = []
    for cert in checked["verified_final_certificates"]:
        order = [member["validator_id"] for member in cert["session_validators"]]
        if len(order) != len(member_of) or set(order) != set(member_of):
            raise RuntimeError(
                "Verified session order differs from the declared committee"
            )
        slot = cert["slot"]
        kind = cert["candidate_kind"]
        leader_slot = slot if kind == "ordinary" else cert["empty_parent_slot"]
        expected = order[leader_slot // slots_per_window % len(order)]
        entry = {
            "seqno": checked["block"]["seqno"],
            "catchain_seqno": checked["gen_catchain_seqno"],
            "session_id": cert["session_id"],
            "slot": slot,
            "candidate_kind": kind,
            "leader_slot": leader_slot,
            "window": leader_slot // slots_per_window,
            "scheduled_member": member_of[expected],
            "creator_member": member_of[checked["created_by"]],
            "candidate_hash": cert["candidate_hash"],
            "gen_utime": checked["gen_utime"],
            "certificate_source": cert["source"],
            "signers": sorted(member_of[v] for v in cert["validator_ids"]),
            "verified_weight": cert["verified_weight"],
            "session_order": [member_of[v] for v in order],
        }
        if kind == "ordinary" and entry["scheduled_member"] != entry["creator_member"]:
            raise RuntimeError(
                f"Finalized MC{entry['seqno']} slot {slot} was created off the leader schedule"
            )
        # Weight is the sum of distinct signers' session weights, never a count.
        session_weight = {
            m["validator_id"]: m["weight"] for m in cert["session_validators"]
        }
        if (
            len(set(cert["validator_ids"])) != len(cert["validator_ids"])
            or cert["verified_weight"]
            != sum(session_weight[v] for v in cert["validator_ids"])
            or cert["verified_weight"] < quorum_threshold(sum(session_weight.values()))
        ):
            raise RuntimeError(
                "Verified final weight is not a distinct weighted quorum"
            )
        entries.append(entry)
    return entries


def session_orders(entries):
    orders = {}
    for entry in entries:
        if orders.setdefault(
            entry["catchain_seqno"], (entry["session_id"], entry["session_order"])
        ) != (entry["session_id"], entry["session_order"]):
            raise RuntimeError(
                "One catchain session has two verified identities or orders"
            )
    return orders


def skipped_window(rows, orders, member, spw, quorum, weights, after, before):
    """A window led by `member` whose every slot this native node skip-certified while it stalled."""
    skips = {}
    for row in rows:
        if (
            row["kind"] != "skip"
            or not after <= row["time"] < before
            or row["catchain_seqno"] not in orders
        ):
            continue
        order = orders[row["catchain_seqno"]][1]
        signers = [order[i] for i in row["signers"]]
        if member in signers or sum(weights[i] for i in signers) < quorum:
            raise RuntimeError(
                "A stalled leader signed, or a skip certificate lacks quorum"
            )
        skips.setdefault((row["catchain_seqno"], row["slot"]), signers)
    for cc, slot in sorted(skips):
        order = orders[cc][1]
        window = slot // spw
        if (
            slot % spw == 0
            and order[window % len(order)] == member
            and all((cc, window * spw + k) in skips for k in range(spw))
        ):
            return {
                "catchain_seqno": cc,
                "window": window,
                "slots": list(range(window * spw, (window + 1) * spw)),
                "signers": {
                    str(window * spw + k): skips[(cc, window * spw + k)]
                    for k in range(spw)
                },
            }
    return None


def compile_role_matrix(
    entries, native_views, rust_views, orders, count, cpp_count, weights=None
):
    """Every member as leader and as Notarize/Finalize/Skip signer, in every view.

    With `weights`, every native certificate must also reach the weighted quorum.
    """
    matrix = {
        str(i): {
            "language": "cpp" if i < cpp_count else "rust",
            "leader_blocks": 0,
            **{f"native_{kind}": {} for kind in VOTE_KINDS},
            **(
                {f"own_{kind}_votes": 0 for kind in VOTE_KINDS}
                if i >= cpp_count
                else {}
            ),
        }
        for i in range(count)
    }
    for entry in entries:
        if entry["candidate_kind"] == "ordinary":
            matrix[str(entry["creator_member"])]["leader_blocks"] += 1
    for name, rows in native_views.items():
        for row in rows:
            if row["catchain_seqno"] not in orders:
                continue
            order = orders[row["catchain_seqno"]][1]
            if row["width"] != len(order):
                raise RuntimeError(
                    "Native certificate width differs from the verified session"
                )
            if weights is not None and sum(
                weights[order[i]] for i in row["signers"]
            ) < quorum_threshold(sum(weights.values())):
                raise RuntimeError("A native certificate lacks the weighted quorum")
            for index in row["signers"]:
                cell = matrix[str(order[index])][f"native_{row['kind']}"]
                cell[name] = cell.get(name, 0) + 1
    sessions = {base64.b64decode(session).hex() for session, _ in orders.values()}
    for member, votes in rust_views.items():
        for vote in votes:
            if vote["session_hex"] in sessions:
                matrix[str(member)][f"own_{vote['kind']}_votes"] += 1
    missing = []
    for member, row in matrix.items():
        if row["leader_blocks"] == 0:
            missing.append(f"{member}:leader")
        for kind in VOTE_KINDS:
            if set(row[f"native_{kind}"]) != set(native_views):
                missing.append(f"{member}:native_{kind}")
            if row["language"] == "rust" and row[f"own_{kind}_votes"] == 0:
                missing.append(f"{member}:own_{kind}")
    return matrix, missing


def analyze_roles(
    root, receipt, entries, native_texts, rust_texts, cpp_count, weights, spw, member_of
):
    """Join authenticated checkpoints, native certificate logs and Rust votes."""
    count = len(weights)
    quorum = quorum_threshold(sum(weights.values()))
    # The main matrix phase retained its own authenticated checkpoints.
    for path in sorted((root / "checks").glob("*/checked.json")):
        entries.extend(
            dict(e, sample=str(path.parent.relative_to(root)))
            for e in schedule_entries(json.loads(path.read_text()), member_of, spw)
        )
    orders = session_orders(entries)
    native_views, native_positions = {}, {}
    for name, text in native_texts.items():
        i = int(name.removeprefix("cpp-"))
        native_views[name] = native_certificates(text)
        native_positions[name] = groups = native_groups(text)
        for cc, (_, order) in orders.items():
            if cc in groups and order[groups[cc]["index"]] != i:
                raise RuntimeError(
                    "A native node holds a different position than the verified session order"
                )
    rust_views = {i: rust_votes(text) for i, text in rust_texts.items()}
    # Native member zero logged a final certificate for every authenticated
    # final slot and candidate. A served copy may carry another valid quorum
    # of the same final votes: a Rust endpoint aggregates its own, and the
    # native pool may keep a certificate received from a peer. Each served
    # signer set is recorded against the logged ones; all are weighted quorums.
    same, other = 0, []
    for entry in entries:
        matches = [
            row
            for row in native_views["cpp-0"]
            if row["kind"] == "finalize"
            and row["catchain_seqno"] == entry["catchain_seqno"]
            and row["slot"] == entry["slot"]
            and row["candidate_hash"] == entry["candidate_hash"]
        ]
        if not matches:
            raise RuntimeError(
                f"Native source did not log the final certificate of MC{entry['seqno']}"
            )
        order = orders[entry["catchain_seqno"]][1]
        logged = [sorted(order[i] for i in row["signers"]) for row in matches]
        if entry["signers"] in logged:
            same += 1
        else:
            other.append(
                {
                    "seqno": entry["seqno"],
                    "slot": entry["slot"],
                    "source": entry["certificate_source"],
                    "served": entry["signers"],
                    "native_logged": logged,
                }
            )
    receipt["final_signers_vs_native_log"] = {"same": same, "other_quorum": other}
    for member, stall in receipt["stalls"].items():
        member = int(member)
        windows = {}
        for name, rows in native_views.items():
            if name == f"cpp-{member}":
                continue
            window = skipped_window(
                rows,
                orders,
                member,
                spw,
                quorum,
                weights,
                stall["paused_at_native"],
                stall["resumed_at_native"],
            )
            if window is None:
                raise RuntimeError(
                    f"{name} did not skip-certify a whole window of stalled leader {member}"
                )
            windows[name] = window
        anchor = windows["cpp-0"]
        session = base64.b64decode(orders[anchor["catchain_seqno"]][0]).hex()
        for i, votes in rust_views.items():
            if i == member:
                continue
            own = {
                v["slot"]
                for v in votes
                if v["kind"] == "skip" and v["session_hex"] == session
            }
            if not set(anchor["slots"]) <= own:
                raise RuntimeError(
                    f"Rust member {i} did not cast Skip for the stalled window slots"
                )
        later = [
            e
            for e in stall["finalized_during_stall"]
            if e["candidate_kind"] == "ordinary"
            and e["catchain_seqno"] == anchor["catchain_seqno"]
            and e["window"] > anchor["window"]
        ]
        if not later:
            raise RuntimeError(
                "No finalized block followed the skipped window during the stall"
            )
        stall["skipped_windows"] = windows
        stall["finalized_after_skipped_window"] = later[0]
    standstill = receipt.get("standstill")
    if standstill is not None:
        # Recovery after the hold runs through the protocol's own timeouts:
        # the native source records the skip certificates formed after resume.
        resumed = native_time(standstill["resumed_at_unix"])
        last = max(e["slot"] for e in standstill["fresh_leaders"].values())
        standstill["skip_certificates_after_resume"] = [
            {
                "catchain_seqno": row["catchain_seqno"],
                "slot": row["slot"],
                "signers": [
                    orders[row["catchain_seqno"]][1][i] for i in row["signers"]
                ],
            }
            for row in native_views["cpp-0"]
            if row["kind"] == "skip"
            and row["time"] >= resumed
            and row["catchain_seqno"] in orders
            and standstill["last_slot_before"] < row["slot"] <= last
        ]
    for phase in receipt.get("loopback", {}).values():
        if "restored_at_native" not in phase:
            continue
        # Timeouts only add skips; every block finalized meanwhile passed the
        # same native checks. Each native certificate counts distinct signers.
        window = (phase["armed_at_native"], phase["restored_at_native"])
        phase["native_certificates_while_impaired"] = {
            name: {
                kind: sorted(
                    {
                        row["slot"]
                        for row in rows
                        if row["kind"] == kind and window[0] <= row["time"] < window[1]
                    }
                )
                for kind in VOTE_KINDS
            }
            for name, rows in native_views.items()
        }
    matrix, missing = compile_role_matrix(
        entries, native_views, rust_views, orders, count, cpp_count, weights
    )
    receipt.update(
        role_matrix=matrix,
        missing_roles=missing,
        schedule_checked_certificates=len(entries),
        ordinary_schedule_checked=sum(
            e["candidate_kind"] == "ordinary" for e in entries
        ),
        session_orders={
            str(cc): {"session_id": s, "order": o} for cc, (s, o) in orders.items()
        },
        native_positions=native_positions,
    )
    return missing


async def exercise_role_matrix(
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
    plan = role_matrix_plan(profile, args.cpp_count)
    count = matrix_committee_size(profile, args.cpp_count)
    weights = matrix_weights(profile, args.cpp_count)
    spw = profile["consensus"]["slots_per_leader_window"]
    total = sum(weights.values())
    quorum = quorum_threshold(total)
    directory = root / "role-matrix"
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
        "slots_per_leader_window": spw,
        "same_processes": True,
        "manual_database_repair": False,
    }
    stopped = set()
    histories = [{} for _ in nodes]
    entries = []
    labels = set()

    def save():
        write(directory / "receipt.json", receipt)

    def budget():
        if time.monotonic() >= deadline:
            raise TimeoutError("Role matrix exceeded its declared phase budget")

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

    async def check(infos, label):
        budget()
        target = directory / label
        target.mkdir()
        labels.add(label)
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
            "certificates": [proof],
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
        entries.extend(found)
        return checked, found

    def certified_by(found, members):
        return all(
            set(members) <= set(e["signers"]) and e["verified_weight"] >= quorum
            for e in found
        )

    async def await_member_back(member, since, floor, label):
        """The resumed member signs a final certificate and leads an ordinary block again."""
        signed = led = None
        until = min(deadline, time.monotonic() + plan["recovery_seconds"])
        while signed is None or led is None:
            if time.monotonic() >= until:
                raise TimeoutError(f"Member {member} did not recover its roles")
            infos = await common(list(range(count)), floor)
            floor = infos[0]["last"]["seqno"]
            checked, found = await check(infos, f"{label}-{floor}")
            if checked["gen_utime"] <= since:
                continue
            for e in found:
                if member in e["signers"]:
                    signed = signed or e
                if e["candidate_kind"] == "ordinary" and e["creator_member"] == member:
                    led = led or e
        return {"signed": signed, "led": led}, floor

    save()
    floor = 0
    try:
        infos = await common(list(range(count)), floor)
        floor = infos[0]["last"]["seqno"]
        await check(infos, f"healthy-{floor}")
        receipt["stalls"] = {}
        for member in plan["stall_members"]:
            live = [i for i in range(count) if i != member]
            stall = {
                "member": member,
                "language": "cpp" if member < args.cpp_count else "rust",
                "live_weight": sum(weights[i] for i in live),
            }
            stall["stop_states"] = await pause([member])
            paused_at = time.time()
            stall["paused_at_unix"] = paused_at
            stall["paused_at_native"] = native_time(paused_at)
            end = time.monotonic() + plan["observe_seconds"]
            fresh = []
            while time.monotonic() < end or not fresh:
                if time.monotonic() >= end + plan["recovery_seconds"]:
                    raise TimeoutError(
                        "Live quorum did not finalize while one leader stalled"
                    )
                infos = await common(live, floor)
                floor = infos[0]["last"]["seqno"]
                checked, found = await check(infos, f"stall-{member}-{floor}")
                if checked["gen_utime"] <= paused_at:
                    continue
                if any(member in e["signers"] for e in found) or not certified_by(
                    found, []
                ):
                    raise RuntimeError(
                        "A finalized block during the stall counts the stalled member"
                    )
                fresh.extend(found)
            stall["finalized_during_stall"] = fresh
            stall["resumed_at_unix"] = resume([member])
            stall["resumed_at_native"] = native_time(stall["resumed_at_unix"])
            stall["recovered"], floor = await await_member_back(
                member, stall["resumed_at_unix"], floor, f"stall-{member}-back"
            )
            receipt["stalls"][str(member)] = stall
            save()
        standstill = {"members": plan["standstill_members"]}
        live = [i for i in range(count) if i not in plan["standstill_members"]]
        standstill["live_members"] = live
        standstill["live_weight"] = sum(weights[i] for i in live)
        last_slot = max(e["slot"] for e in entries)
        standstill["stop_states"] = await pause(plan["standstill_members"])
        standstill["paused_at_unix"] = time.time()
        settle = time.monotonic() + plan["settle_seconds"]
        while time.monotonic() < settle:
            budget()
            audit()
            await asyncio.sleep(0.1)
        baseline = await common(live, -1)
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
                        "A below-quorum finalized head advanced during the standstill"
                    )
            if len({identity(v["last"]) for v in heads.values()}) != 1:
                raise RuntimeError(
                    "Below-quorum live members disagree on the finalized head"
                )
            observations += 1
            audit()
            await asyncio.sleep(0.2)
        standstill.update(
            baseline_head=baseline[live[0]]["last"],
            observations=observations,
            observation_seconds=time.monotonic() - observation_started,
            held_head=heads[live[0]]["last"],
        )
        standstill["resumed_at_unix"] = resume(plan["standstill_members"])
        floor = heads[live[0]]["last"]["seqno"]
        recovered, roles = None, {}
        until = time.monotonic() + plan["recovery_seconds"]
        while recovered is None or len(roles) != count:
            if time.monotonic() >= until:
                raise TimeoutError("Committee did not recover after the standstill")
            infos = await common(list(range(count)), floor)
            floor = infos[0]["last"]["seqno"]
            checked, found = await check(infos, f"standstill-back-{floor}")
            if checked["gen_utime"] <= standstill["resumed_at_unix"]:
                continue
            if recovered is None and certified_by(found, plan["standstill_members"]):
                recovered = found
            for e in found:
                if e["candidate_kind"] == "ordinary":
                    roles.setdefault(str(e["creator_member"]), e)
        standstill.update(
            recovered=recovered,
            fresh_leaders=roles,
            last_slot_before=last_slot,
            first_slot_after=min(e["slot"] for e in recovered),
        )
        if standstill["first_slot_after"] <= last_slot:
            raise RuntimeError("Recovered finality did not move past the stalled slots")
        receipt["standstill"] = standstill
        save()
        receipt["loopback"] = {}
        for mode in plan["loopback_impairments"]:
            phase = {"mode": mode, "netem": LOOPBACK_MODES[mode], "commands": []}
            receipt["loopback"][mode] = phase
            phase["seqno_before"] = floor
            owned = await impair_loopback(phase, mode)
            try:
                phase["armed_at_unix"] = time.time()
                phase["armed_at_native"] = native_time(phase["armed_at_unix"])
                end = time.monotonic() + plan["observe_seconds"]
                phase["finalized_while_impaired"] = []
                while time.monotonic() < end:
                    try:
                        infos = await asyncio.wait_for(
                            common(list(range(count)), floor), end - time.monotonic()
                        )
                    except TimeoutError:
                        break
                    floor = infos[0]["last"]["seqno"]
                    checked, found = await check(infos, f"{mode}-{floor}")
                    if not certified_by(found, []):
                        raise RuntimeError(
                            "A block finalized under impairment lacks an authenticated quorum"
                        )
                    if checked["gen_utime"] > phase["armed_at_unix"]:
                        phase["finalized_while_impaired"].extend(found)
            finally:
                phase["statistics"] = await restore_loopback(phase, owned)
                phase["restored_at_unix"] = time.time()
                phase["restored_at_native"] = native_time(phase["restored_at_unix"])
            if phase["statistics"]["packets"] == 0:
                raise RuntimeError(
                    "The loopback impairment carried no validator traffic"
                )
            # Duplicated and reordered carriers must not stop finality; a delay
            # beyond the deadlines may only slow it.
            if mode != "delay" and not phase["finalized_while_impaired"]:
                raise RuntimeError(f"No authenticated finality under {mode} impairment")
            until = time.monotonic() + plan["recovery_seconds"]
            after = []
            while (
                len(
                    {
                        e["creator_member"]
                        for e in after
                        if e["candidate_kind"] == "ordinary"
                    }
                )
                != count
            ):
                if time.monotonic() >= until:
                    raise TimeoutError(
                        f"Committee did not resume rotation after {mode}"
                    )
                infos = await common(list(range(count)), floor)
                floor = infos[0]["last"]["seqno"]
                checked, found = await check(infos, f"{mode}-back-{floor}")
                if checked["gen_utime"] > phase["restored_at_unix"]:
                    after.extend(found)
            phase["rotation_after_restore"] = after
            save()
    finally:
        resume(sorted(stopped))
        receipt["all_resumed_at_unix"] = time.time()
        save()
    audit()
    native_texts = {
        f"cpp-{i}": (Path(node._directory) / "log").read_text(errors="replace")
        for i, node in enumerate(cpp_nodes)
    }
    rust_texts = {
        i: (rust[i]["directory"] / "node.log").read_text(errors="replace") for i in rust
    }
    missing = analyze_roles(
        root,
        receipt,
        entries,
        native_texts,
        rust_texts,
        args.cpp_count,
        weights,
        spw,
        member_of,
    )
    write(directory / "schedule.json", entries)
    if missing:
        save()
        raise RuntimeError(f"Role matrix cells are missing: {missing}")
    if any(digest(Path(name)) != expected for name, expected in artifacts.items()):
        raise RuntimeError("Role matrix artifact changed during validation")
    receipt.update(
        phase="completed",
        elapsed_seconds=time.monotonic() - started,
        completed_at_unix=time.time(),
    )
    save()
    return receipt
