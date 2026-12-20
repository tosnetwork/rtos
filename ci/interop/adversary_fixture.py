"""A malicious committee member and a network fault matrix on one mixed committee.

Two native and two Rust validators with unequal weights (20/30/25/15, quorum 60
of 90) share one masterchain session. Rust member 3 is the adversary: its node,
built with the isolated test feature, runs `RTOS_TEST_ADVERSARY_CONTROL` and
sends crafted traffic on its own authenticated overlay while otherwise running
the honest protocol. It signs as other members only with the public
deterministic test seeds every member of this fixture uses.

Phases, each judged from the native nodes' own logs, the Rust members' own logs
and authenticated finalized blocks checked by the native block checker:

1. Forged certificates: below the weighted quorum, a repeated signer, an
   impersonated signer, swapped signers, an outsider's key, signatures over
   another session or slot. Every native node and the honest Rust member must
   refuse each one; a valid control sent the same way must be accepted by all.
1b. Randomized re-signature: on the masterchain and a workchain session, the
   adversary re-broadcasts its own notarize and finalize votes with fresh valid
   signature bytes and sends one valid skip certificate twice, the second copy
   with every signature made again. Nobody may count the event twice, report
   an equivocation or refuse a copy, and every committed certificate (the
   authenticated masterchain final certificates and the honest Rust member's
   captured workchain finality carriers) names each signer once.
2. Certificate before candidate: a valid notarization certificate of the
   adversary's own candidate is delivered before the candidate (delayed, or
   never broadcast and only served on request). Every member must resolve it
   to the same candidate and keep finalizing.
3. Slow signature verification on Rust member 2 while the adversary withholds
   its leader window and delivers a leader-signed invalid block late (just
   before and after the first-block deadline). Nobody may notarize or finalize
   it; deadlines only add skips.
4. Network faults: one member partitioned and recovered, whole-loopback loss,
   duplication and reordering, then the adversary leader exits for good. The
   survivors must keep authenticated finality throughout and resume rotation.

A second declared case (`wire_fault_fixture.py`) runs only defective FEC and
compressed-candidate broadcasts from the same adversary seat.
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

import resigned_signature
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
from network_faults import PacketFault, require_namespace
from publication_capture import read_capture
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
    rust_votes,
    schedule_entries,
    session_orders,
)
from wire_fault_fixture import (
    WIRE_FAULT_PLAN,
    exercise_wire_faults,
    judge_wire_faults,
    segment,
    wire_fault_plan,
)

ADVERSARY_WEIGHTS = {0: 20, 1: 30, 2: 25, 3: 15}
ADVERSARY_PLAN = {
    "adversary_member": 3,
    "slow_member": 2,
    "partition_member": 1,
    "forgeries": [
        ["valid_quorum", "skip"],
        ["below_quorum", "finalize"],
        ["duplicate_signer", "finalize"],
        ["impersonated_signer", "finalize"],
        ["swapped_signers", "notarize"],
        ["outsider_signer", "finalize"],
        ["other_session_quorum", "finalize"],
        ["other_session_completes", "notarize"],
        ["other_slot_quorum", "skip"],
    ],
    "slots_ahead": 12,
    "forgery_spacing_seconds": 6,
    "certificate_first": [[300, False], [1, True]],
    "late_invalid_delays_ms": [900, 1600],
    "slow_verification_ms": [15, 30000],
    "loopback_impairments": ["loss", "duplicate", "reorder"],
    "resigned_chains": ["masterchain", "workchain"],
    "resigned_votes": [["notarize", 1], ["finalize", 1]],
    "resigned_certificates": ["skip"],
    "observe_seconds": 12,
    "recovery_seconds": 120,
    "phase_budget_seconds": 1200,
}
FAULT_MODES = {
    "loss": ["loss", "10%"],
    "duplicate": ["duplicate", "100%"],
    "reorder": ["delay", "100ms", "reorder", "50%", "gap", "3"],
}
SEED_LABEL = "n6-validator-seed-{}"
OUTSIDER_LABEL = "rtos-adversary-outsider-seed"
NATIVE_STAMP = re.compile(r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\]")
NATIVE_MC = "[!valgroup(-1,8000000000000000).{}."
RUST_STAMP = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+) ")


def adversary_plan(profile, cpp_count):
    plan = profile.get("adversary_matrix")
    if plan is None:
        return None
    if matrix_committee_size(profile, cpp_count) != 4 or cpp_count != 2:
        raise ValueError(
            "The adversary matrix requires two native and two Rust members"
        )
    if matrix_weights(profile, cpp_count) != ADVERSARY_WEIGHTS:
        raise ValueError(
            "The adversary matrix requires the declared 20/30/25/15 weights"
        )
    if plan.get("case") == WIRE_FAULT_PLAN["case"]:
        wire_fault_plan(plan)
    elif plan != ADVERSARY_PLAN:
        raise ValueError("The adversary matrix differs from the declared case")
    if any(
        profile.get(key) is not None
        for key in [
            "threshold_fault",
            "observer_budget",
            "weighted_quorum_pause",
            "initial_probe_pause",
            "private_observer",
            "role_matrix",
        ]
    ):
        raise ValueError("The adversary matrix must be a separate declared case")
    total = sum(ADVERSARY_WEIGHTS.values())
    quorum = quorum_threshold(total)
    for key in ["adversary_member", "slow_member", "partition_member"]:
        if key not in plan:
            continue
        if total - ADVERSARY_WEIGHTS[plan[key]] < quorum:
            raise ValueError("Losing one faulty member must leave a live quorum")
    if plan["adversary_member"] < cpp_count or plan["slow_member"] < cpp_count:
        raise ValueError("Adversary and slow-verification members must be Rust nodes")
    if plan.get("partition_member") == 0:
        raise ValueError("Native member zero stays connected as the certificate source")
    return json.loads(json.dumps(plan))


def control_directory(root, member):
    return root / "adversary" / f"control-{member}"


def capture_directory(root):
    return root / "adversary" / "wc-capture"


def prepare_control(root, member):
    """The node's control directory exists, empty and owned, before it starts.
    The honest Rust member also gets an idle workchain carrier capture."""
    directory = control_directory(root, member)
    directory.mkdir(parents=True)
    environment = {"RTOS_TEST_ADVERSARY_CONTROL": str(directory.resolve())}
    if member == ADVERSARY_PLAN["slow_member"]:
        capture = capture_directory(root)
        capture.mkdir()
        environment["RTOS_TEST_PUBLICATION_CAPTURE"] = str(capture.resolve())
    return environment


SESSION_CREATED = re.compile(
    r"SESSION_LIFECYCLE: created shard=(-?\d+):8000000000000000 cc_seqno=(\d+) "
    r"session_id=([0-9a-f]{64}) "
)


def newest_session(text, workchain):
    """The newest validator session of `workchain` a Rust member created."""
    found = [
        (int(cc), session)
        for wc, cc, session in SESSION_CREATED.findall(text)
        if int(wc) == workchain
    ]
    if not found:
        return None
    cc, session = max(found)
    return {"session_id": session, "catchain_seqno": cc}


def public_seed(member):
    return hashlib.sha256(SEED_LABEL.format(member).encode()).hexdigest()


def native_lines(text, needle, catchain_seqno):
    """Native log lines of one masterchain session containing `needle`."""
    rows = []
    tag = NATIVE_MC.format(catchain_seqno)
    for line in ANSI.sub("", text).splitlines():
        if needle not in line or tag not in line:
            continue
        stamp = NATIVE_STAMP.search(line)
        if stamp:
            rows.append({"time": stamp.group(1), "line": line.strip()})
    return rows


def rust_lines(text, needle, session_hex):
    rows = []
    for line in text.splitlines():
        if needle not in line or session_hex[:8] not in line:
            continue
        stamp = RUST_STAMP.match(line)
        rows.append({"time": stamp.group(1) if stamp else None, "line": line.strip()})
    return rows


def b64(hex_hash):
    return base64.b64encode(bytes.fromhex(hex_hash)).decode()


def judge_forgeries(sent, native_texts, rust_text, spacing):
    """Every forgery refused by every native node and the honest Rust member;
    the valid control accepted by all of them."""
    verdicts = []
    for receipt in sent:
        cc = receipt["catchain_seqno"]
        rust_refused = rust_lines(
            rust_text, "on_certificate: REJECTED from", receipt["session_id"]
        )
        start = native_time(receipt["sent_at_unix_ms"] / 1000)
        end = native_time(receipt["sent_at_unix_ms"] / 1000 + spacing)
        rust_window = [
            r
            for r in rust_refused
            if r["time"] is not None and start <= r["time"] < end
        ]
        verdict = {
            "sequence": receipt["sequence"],
            "catchain_seqno": cc,
            "forgery": receipt["forgery"],
            "vote": receipt["vote"],
            "slot": receipt["slot"],
            "claimed_weight": receipt["claimed_weight"],
            "valid_distinct_weight": receipt["valid_distinct_weight"],
            "native": {},
            "rust_refusals": [r["line"] for r in rust_window],
        }
        for name, text in native_texts.items():
            refused = [
                r
                for r in native_lines(text, "Dropping bad certificate from", cc)
                if start <= r["time"] < end
            ]
            obtained = [
                row
                for row in native_certificates(text)
                if row["catchain_seqno"] == cc
                and row["slot"] == receipt["slot"]
                and row["kind"] == receipt["vote"]
                and (
                    receipt["candidate_hash"] is None
                    or row["candidate_hash"] == receipt["candidate_hash"]
                )
            ]
            verdict["native"][name] = {
                "refusals": [r["line"] for r in refused],
                "obtained": obtained,
            }
            if receipt["expected_valid"]:
                if refused or not any(start <= row["time"] < end for row in obtained):
                    raise RuntimeError(
                        f"{name} did not accept the valid control certificate"
                    )
                first = min(obtained, key=lambda row: row["time"])
                if first["time"] < start:
                    raise RuntimeError(
                        "The control slot was certified before the control"
                    )
            else:
                if len(refused) != 1:
                    raise RuntimeError(
                        f"{name} logged {len(refused)} refusals of {receipt['forgery']}"
                    )
                if receipt["candidate_hash"] is not None and obtained:
                    raise RuntimeError(
                        f"{name} obtained a certificate for a forged candidate"
                    )
        if receipt["expected_valid"]:
            if rust_window:
                raise RuntimeError("The honest Rust member refused the valid control")
        elif len(rust_window) != 1:
            raise RuntimeError(
                f"The honest Rust member logged {len(rust_window)} refusals of {receipt['forgery']}"
            )
        verdicts.append(verdict)
    return verdicts


CHILD = re.compile(
    r"CandidateReceived@\S+\{candidate=Candidate\{id=\{(\d+), ([A-Za-z0-9+/=]+), "
)


def judge_certificate_first(
    receipt, native_texts, rust_votes_of_members, honest_text, honest_verdicts
):
    """The early certificate was obtained by every native node, which resolved
    the same candidate; nothing else was certified for that slot. The honest
    Rust member refused nothing meanwhile and finalized the candidate or a
    child the native nodes received on top of it."""
    slot, wanted = receipt["slot"], receipt["candidate_hash"]
    cc, session_hex = receipt["catchain_seqno"], receipt["session_id"]
    sent = native_time(receipt["certificate_sent_at_unix_ms"] / 1000)
    verdict = {
        "catchain_seqno": cc,
        "slot": slot,
        "candidate_hash": wanted,
        "native": {},
        "rust": {},
    }
    for name, text in native_texts.items():
        rows = [
            r
            for r in native_certificates(text)
            if r["catchain_seqno"] == cc and r["slot"] == slot
        ]
        if any(r["kind"] != "skip" and r["candidate_hash"] != wanted for r in rows):
            raise RuntimeError(f"{name} certified another candidate for the early slot")
        notar = [r for r in rows if r["kind"] == "notarize"]
        final = [r for r in rows if r["kind"] == "finalize"]
        if not notar or min(r["time"] for r in notar) < sent:
            raise RuntimeError(
                f"{name} did not obtain the early notarization certificate"
            )
        # A candidate only served on request may be finalized as the parent of
        # a finalized child, without a final certificate of its own.
        identity = f"candidate=Candidate{{id={{{slot}, {b64(wanted)}, "
        applied = [
            r for r in native_lines(text, "FinalizeBlock@", cc) if identity in r["line"]
        ]
        if not final and not applied:
            raise RuntimeError(f"{name} did not finalize the early-certified candidate")
        verdict["native"][name] = {
            "notarized_at": min(r["time"] for r in notar),
            "notarization_signers": notar[0]["signers"],
            "final_certificate_at": min(r["time"] for r in final) if final else None,
            "finalization_signers": final[0]["signers"] if final else None,
            "finalized_block_at": applied[0]["time"] if applied else None,
        }
    for member, votes in rust_votes_of_members.items():
        own = [
            v for v in votes if v["session_hex"] == session_hex and v["slot"] == slot
        ]
        verdict["rust"][str(member)] = sorted({v["kind"] for v in own})
    end = native_time(receipt["certificate_sent_at_unix_ms"] / 1000 + 5)
    refused = [
        r["line"]
        for r in rust_lines(
            honest_verdicts, "on_certificate: REJECTED from", session_hex
        )
        if r["time"] is not None and sent <= r["time"] < end
    ]
    if refused:
        raise RuntimeError("The honest Rust member refused the early certificate")
    parent = f"parent={{{slot}, {b64(wanted)}, "
    accepted = {(slot, wanted)}
    for text in native_texts.values():
        for r in native_lines(text, "CandidateReceived@", cc):
            child = CHILD.search(r["line"])
            if child and parent in r["line"]:
                accepted.add(
                    (int(child.group(1)), base64.b64decode(child.group(2)).hex())
                )
    finalized = [
        line.strip()
        for line in honest_text.splitlines()
        if f"Session {session_hex[:8]} FINALIZED: slot=s" in line
        and any(f"slot=s{s}, hash={h[:8]} " in line for s, h in accepted)
    ]
    if not finalized:
        raise RuntimeError(
            "The honest Rust member did not finalize the early candidate"
        )
    verdict["honest_rust_finalized"] = finalized
    return verdict


def judge_late_invalid(receipt, native_texts, rust_texts, spw):
    """The late invalid block reached every native node and was never
    notarized or finalized; the withheld window was skipped. A native node
    that received it before skip-certifying its slot must have validated and
    rejected it; one that received it after skips it unvalidated."""
    slot, bad = receipt["slot"], receipt["invalid_candidate_hash"]
    cc, session_hex = receipt["catchain_seqno"], receipt["session_id"]
    window = range(receipt["window"] * spw, (receipt["window"] + 1) * spw)
    verdict = {
        "catchain_seqno": cc,
        "slot": slot,
        "invalid_candidate_hash": bad,
        "native": {},
        "rust": {},
    }
    for name, text in native_texts.items():
        rows = [
            r
            for r in native_certificates(text)
            if r["catchain_seqno"] == cc and r["slot"] in window
        ]
        if any(r["kind"] != "skip" for r in rows if r["slot"] == slot):
            raise RuntimeError(f"{name} certified a candidate for the withheld slot")
        if any(r["candidate_hash"] == bad for r in rows):
            raise RuntimeError(f"{name} certified the invalid candidate")
        skipped = sorted({r["slot"] for r in rows if r["kind"] == "skip"})
        if skipped != list(window):
            raise RuntimeError(f"{name} did not skip the whole withheld window")
        identity = f"candidate=Candidate{{id={{{slot}, {b64(bad)}, "
        received = [
            r["time"]
            for r in native_lines(text, "CandidateReceived@", cc)
            if identity in r["line"]
        ]
        if not received:
            raise RuntimeError(f"{name} never received the late invalid block")
        skip_certified = min(
            r["time"] for r in rows if r["kind"] == "skip" and r["slot"] == slot
        )
        rejected = [
            r["line"]
            for r in native_lines(text, "is rejected", cc)
            if b64(bad) in r["line"]
        ]
        before_skip = min(received) < skip_certified
        if before_skip and not rejected:
            raise RuntimeError(
                f"{name} did not validate and reject the late invalid block"
            )
        verdict["native"][name] = {
            "skipped_slots": skipped,
            "received_at": min(received),
            "skip_certified_at": skip_certified,
            "received_before_skip": before_skip,
            "rejections": rejected,
        }
    for member, text in rust_texts.items():
        votes = [
            v
            for v in rust_votes(text)
            if v["session_hex"] == session_hex and v["slot"] == slot
        ]
        verdict["rust"][str(member)] = {
            "votes": sorted({v["kind"] for v in votes}),
            "refusals": [
                line.strip()
                for line in text.splitlines()
                if "candidate_decision_fail" in line
                and session_hex in line
                and bad in line
            ],
        }
    honest = verdict["rust"].get(str(ADVERSARY_PLAN["slow_member"]), {"votes": []})
    if "notarize" in honest["votes"] or "finalize" in honest["votes"]:
        raise RuntimeError(
            "The honest Rust member voted for a block in the withheld slot"
        )
    return verdict


def exited_leader_windows(rows, orders, member, spw, after):
    """Whole windows the exited `member` leads that one native node
    skip-certified after it left, as (catchain_seqno, window) pairs."""
    skipped = {}
    for row in rows:
        if (
            row["kind"] == "skip"
            and row["time"] >= after
            and row["catchain_seqno"] in orders
        ):
            skipped.setdefault(row["catchain_seqno"], set()).add(row["slot"])
    windows = set()
    for cc, slots in skipped.items():
        order = orders[cc][1]
        for slot in slots:
            window = slot // spw
            if order[window % len(order)] == member and all(
                s in slots for s in range(window * spw, (window + 1) * spw)
            ):
                windows.add((cc, window))
    return sorted(windows)


async def exercise_adversary_matrix(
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
    plan = adversary_plan(profile, args.cpp_count)
    count = matrix_committee_size(profile, args.cpp_count)
    weights = matrix_weights(profile, args.cpp_count)
    spw = profile["consensus"]["slots_per_leader_window"]
    total = sum(weights.values())
    quorum = quorum_threshold(total)
    directory = root / "adversary-matrix"
    directory.mkdir()
    rust = {n["index"]: n for n in rust_nodes}
    adversary = plan["adversary_member"]
    control = control_directory(root, adversary)
    slow_control = control_directory(root, plan["slow_member"])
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
        "quorum_weight": quorum,
        "slots_per_leader_window": spw,
        "seed_label": SEED_LABEL,
        "manual_database_repair": False,
    }
    exited = set()
    histories = [{} for _ in nodes]
    entries = []
    sequences = {adversary: 0, plan["slow_member"]: 0}

    def save():
        write(directory / "receipt.json", receipt)

    def budget():
        if time.monotonic() >= deadline:
            raise TimeoutError("Adversary matrix exceeded its declared phase budget")

    def audit():
        for i, item in processes.items():
            if int(i) in exited:
                continue
            path = Path(f"/proc/{item['pid']}/stat")
            if not path.exists():
                raise RuntimeError("Original validator process disappeared")
            stat = path.read_text().split()
            if stat[21] != item["start_ticks"] or stat[2] in ("Z", "T", "t"):
                raise RuntimeError(
                    "Original validator process changed, stopped or exited"
                )
        for directory_ in (control, slow_control):
            failures = sorted(p.name for p in directory_.glob("failure-*.json"))
            if failures:
                raise RuntimeError(f"Adversary control failed: {failures}")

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
            if entry["verified_weight"] < quorum:
                raise RuntimeError("A finalized block lacks the weighted quorum")
        entries.extend(found)
        return checked, found

    async def advance(indices, floor, label, after_unix, minimum=1):
        """At least `minimum` authenticated finalized samples generated after `after_unix`."""
        fresh = []
        until = min(deadline, time.monotonic() + plan["recovery_seconds"])
        while len(fresh) < minimum:
            if time.monotonic() >= until:
                raise TimeoutError(f"No authenticated finality during {label}")
            infos = await common(indices, floor)
            floor = infos[0]["last"]["seqno"]
            checked, found = await check(infos, f"{label}-{floor}")
            if checked["gen_utime"] > after_unix:
                fresh.append({"seqno": floor, "certificates": found})
        return fresh, floor

    async def rotation(indices, floor, label, after_unix, leaders):
        seen = {}
        until = min(deadline, time.monotonic() + plan["recovery_seconds"])
        while set(seen) != set(leaders):
            if time.monotonic() >= until:
                raise TimeoutError(
                    f"Leaders {sorted(set(leaders) - set(seen))} did not lead after {label}"
                )
            infos = await common(indices, floor)
            floor = infos[0]["last"]["seqno"]
            checked, found = await check(infos, f"{label}-{floor}")
            if checked["gen_utime"] <= after_unix:
                continue
            for e in found:
                if e["candidate_kind"] == "ordinary" and e["creator_member"] in leaders:
                    seen.setdefault(e["creator_member"], e)
        return seen, floor

    def command(member, action, session_hex):
        sequences[member] += 1
        sequence = sequences[member]
        body = {
            "schema": 1,
            "sequence": sequence,
            "session_id": session_hex,
            "signer_seeds": [public_seed(i) for i in range(count)],
            "outsider_seed": hashlib.sha256(OUTSIDER_LABEL.encode()).hexdigest(),
            "action": action,
        }
        target = control_directory(root, member)
        temporary = target / f".command-{sequence:04}.json"
        write(temporary, body)
        os.replace(temporary, target / f"command-{sequence:04}.json")
        return sequence

    async def wait_receipt(member, sequence, seconds):
        path = control_directory(root, member) / f"receipt-{sequence:04}.json"
        until = min(deadline, time.monotonic() + seconds)
        while not path.exists():
            if time.monotonic() >= until:
                raise TimeoutError(
                    f"Member {member} did not execute command {sequence}"
                )
            audit()
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.05)
        return json.loads(path.read_text())

    async def current_session(floor):
        """The masterchain session of the newest authenticated finalized block."""
        infos = await common(list(range(count)), floor)
        floor = infos[0]["last"]["seqno"]
        _, found = await check(infos, f"session-{floor}")
        if not found:
            raise RuntimeError(
                "A finalized masterchain block carried no final certificate"
            )
        newest = max(found, key=lambda e: e["catchain_seqno"])
        session = {
            "session_id": base64.b64decode(newest["session_id"]).hex(),
            "catchain_seqno": newest["catchain_seqno"],
            "session_order": newest["session_order"],
        }
        return session, floor

    def active_workchain_session():
        """The workchain validator session the adversary voted in last."""
        text = node_text(adversary)
        created = {
            session: {"session_id": session, "catchain_seqno": int(cc)}
            for wc, cc, session in SESSION_CREATED.findall(text)
            if int(wc) == 0
        }
        voted = [v for v in rust_votes(text) if v["session_hex"] in created]
        if not voted:
            raise RuntimeError("The adversary voted in no workchain session")
        return dict(created[voted[-1]["session_hex"]])

    async def chain_session(chain, floor):
        if chain == "masterchain":
            session, floor = await current_session(floor)
            return {**session, "workchain": -1}, floor
        return {**active_workchain_session(), "workchain": 0}, floor

    async def issue(member, action, seconds, floor, chain="masterchain"):
        """Run one command in the current session of `chain`. Sessions rotate
        with the catchain; a command whose session ended unexecuted is issued
        again in its successor."""
        for _ in range(3):
            session, floor = await chain_session(chain, floor)
            sequence = command(member, action, session["session_id"])
            try:
                result = await wait_receipt(member, sequence, seconds)
            except TimeoutError:
                newer, floor = await chain_session(chain, floor)
                late = control_directory(root, member) / f"receipt-{sequence:04}.json"
                if newer["session_id"] == session["session_id"] and not late.exists():
                    raise
                if not late.exists():
                    receipt.setdefault("reissued", []).append(
                        {
                            "member": member,
                            "sequence": sequence,
                            "ended_session": session,
                        }
                    )
                    continue
                result = json.loads(late.read_text())
            if result.get("session_id") != session["session_id"]:
                raise RuntimeError("A command ran in another session than it named")
            result["catchain_seqno"] = session["catchain_seqno"]
            result["session_order"] = session.get("session_order")
            result["workchain"] = session["workchain"]
            return result, floor
        raise TimeoutError(f"Member {member} executed no command across three sessions")

    def verdict_text(member):
        return (rust[member]["directory"] / "verdicts.log").read_text(errors="replace")

    def node_text(member):
        if member in rust:
            return (rust[member]["directory"] / "node.log").read_text(errors="replace")
        return (Path(cpp_nodes[member]._directory) / "log").read_text(errors="replace")

    def log_paths():
        paths = {
            f"cpp-{i}": Path(cpp_nodes[i]._directory) / "log"
            for i in range(args.cpp_count)
        }
        for i in rust:
            paths[f"rust-{i}"] = rust[i]["directory"] / "node.log"
            paths[f"rust-{i}-verdicts"] = rust[i]["directory"] / "verdicts.log"
        return paths

    def log_sizes():
        return {name: path.stat().st_size for name, path in log_paths().items()}

    save()
    floor = 0
    if plan.get("case") == WIRE_FAULT_PLAN["case"]:
        return await wire_fault_case(locals(), plan)
    try:
        infos = await common(list(range(count)), floor)
        floor = infos[0]["last"]["seqno"]
        await check(infos, f"healthy-{floor}")

        # 1. Forged certificates, one per ban period.
        sent = []
        for forgery, vote in plan["forgeries"]:
            forged, floor = await issue(
                adversary,
                {
                    "forged_certificate": {
                        "forgery": forgery,
                        "vote": vote,
                        "slots_ahead": plan["slots_ahead"],
                    }
                },
                10,
                floor,
            )
            sent.append(forged)
            await asyncio.sleep(plan["forgery_spacing_seconds"])
        receipt["forgeries_sent"] = sent
        after_forgeries = time.time()
        receipt["finality_after_forgeries"], floor = await advance(
            list(range(count)), floor, "forgeries", after_forgeries
        )
        save()

        # 1b. The same events under fresh randomized signature bytes, on the
        # masterchain and in a workchain session whose finality carriers the
        # honest Rust member captures meanwhile.
        honest = plan["slow_member"]
        capture = capture_directory(root)
        resigned = {
            "started_at_unix": time.time(),
            "log_offsets_before": log_sizes(),
            "sent": [],
        }
        receipt["resigned"] = resigned
        for chain in plan["resigned_chains"]:
            if chain == "workchain":
                wc_session = active_workchain_session()
                selector = capture / ".selector"
                selector.write_text(
                    f"{processes[str(honest)]['pid']}\n{wc_session['session_id']}\n"
                )
                os.replace(selector, capture / "selector")
                resigned["capture"] = {
                    "member": honest,
                    "pid": processes[str(honest)]["pid"],
                    "session": wc_session,
                    "armed_at_unix": time.time(),
                }
            for kind, delay_ms in plan["resigned_votes"]:
                sent_vote, floor = await issue(
                    adversary,
                    {"resigned_vote": {"vote": kind, "delay_ms": delay_ms}},
                    60,
                    floor,
                    chain,
                )
                resigned["sent"].append(sent_vote)
            for kind in plan["resigned_certificates"]:
                sent_certificate, floor = await issue(
                    adversary,
                    {
                        "resigned_certificate": {
                            "vote": kind,
                            "slots_ahead": plan["slots_ahead"],
                        }
                    },
                    30,
                    floor,
                    chain,
                )
                resigned["sent"].append(sent_certificate)
                await asyncio.sleep(plan["forgery_spacing_seconds"])
            save()
        resigned["finality_after"], floor = await advance(
            list(range(count)), floor, "resigned", time.time()
        )
        until = min(deadline, time.monotonic() + 30)
        while len(list(capture.glob("*.bin"))) < 2 and time.monotonic() < until:
            await asyncio.sleep(0.5)
        os.replace(capture / "selector", capture / "selector.disarmed")
        resigned["capture"]["disarmed_at_unix"] = time.time()
        await asyncio.sleep(1)
        resigned["log_offsets_after"] = log_sizes()
        resigned["ended_at_unix"] = time.time()
        save()

        # 2. Certificate before candidate.
        receipt["certificate_first"] = []
        for delay_ms, withhold in plan["certificate_first"]:
            early, floor = await issue(
                adversary,
                {
                    "certificate_before_candidate": {
                        "delay_ms": delay_ms,
                        "withhold": withhold,
                    }
                },
                60,
                floor,
            )
            sequence = early["sequence"]
            # Finality passes the early slot, with all four leaders back.
            leaders, floor = await rotation(
                list(range(count)),
                floor,
                f"certificate-first-{sequence}",
                early["certificate_sent_at_unix_ms"] / 1000,
                list(range(count)),
            )
            receipt["certificate_first"].append(
                {"receipt": early, "rotation_after": leaders}
            )
            save()

        # 3. Slow verification on the honest Rust member, and late invalid blocks.
        slow, floor = await issue(
            plan["slow_member"],
            {
                "slow_verification": {
                    "delay_ms": plan["slow_verification_ms"][0],
                    "duration_ms": plan["slow_verification_ms"][1],
                }
            },
            10,
            floor,
        )
        slow_sequence = slow["sequence"]
        receipt["slow_verification"] = {"receipt": slow}
        receipt["late_invalid"] = []
        for delay_ms in plan["late_invalid_delays_ms"]:
            late, floor = await issue(
                adversary, {"late_invalid_candidate": {"delay_ms": delay_ms}}, 60, floor
            )
            sequence = late["sequence"]
            fresh, floor = await advance(
                list(range(count)),
                floor,
                f"late-invalid-{sequence}",
                late["candidate_broadcast_at_unix_ms"] / 1000,
            )
            receipt["late_invalid"].append({"receipt": late, "finality_after": fresh})
            save()
        slow_end = slow_control / f"slow-{slow_sequence:04}.json"
        until = min(
            deadline, time.monotonic() + plan["slow_verification_ms"][1] / 1000 + 30
        )
        while not slow_end.exists():
            if time.monotonic() >= until:
                raise TimeoutError("Slow verification did not report its end")
            await asyncio.sleep(0.2)
        receipt["slow_verification"]["end"] = json.loads(slow_end.read_text())
        if receipt["slow_verification"]["end"]["delayed_verifications"] == 0:
            raise RuntimeError("Slow verification delayed no signature check")
        finalized_while_slow = [
            e
            for e in entries
            if slow["accepted_at_unix_ms"] / 1000
            < e["gen_utime"]
            <= slow["until_unix_ms"] / 1000
        ]
        if not finalized_while_slow:
            raise RuntimeError("No authenticated finality while verification was slow")
        receipt["slow_verification"]["finalized_while_slow"] = len(finalized_while_slow)
        leaders, floor = await rotation(
            list(range(count)),
            floor,
            "slow-back",
            slow["until_unix_ms"] / 1000,
            list(range(count)),
        )
        receipt["slow_verification"]["rotation_after"] = leaders
        save()

        # 4a. Partition one member and recover.
        member = plan["partition_member"]
        live = [i for i in range(count) if i != member]
        sockets = await asyncio.to_thread(
            subprocess.run,
            ["ss", "-H", "-uanp"],
            check=True,
            capture_output=True,
            text=True,
        )
        ports = sorted(
            {
                int(field.rsplit(":", 1)[1])
                for line in sockets.stdout.splitlines()
                if f"pid={processes[str(member)]['pid']}," in line
                for field in [line.split()[3]]
            }
        )
        fault = PacketFault(directory / "partition", "partition", ports)
        partition = {"member": member, "ports": ports}
        fault.arm()
        try:
            partition["armed_at_unix"] = fault.armed_at
            end = time.monotonic() + plan["observe_seconds"]
            fresh = []
            while time.monotonic() < end or not fresh:
                if time.monotonic() >= end + plan["recovery_seconds"]:
                    raise TimeoutError("No finality while one member was partitioned")
                infos = await common(live, floor)
                floor = infos[0]["last"]["seqno"]
                checked, found = await check(infos, f"partition-{floor}")
                if checked["gen_utime"] <= fault.armed_at:
                    continue
                if any(member in e["signers"] for e in found):
                    raise RuntimeError(
                        "A partitioned member signed a final certificate"
                    )
                fresh.extend(found)
            partition["finalized_while_partitioned"] = fresh
            partition["statistics"] = fault.statistics()
        finally:
            fault.restore()
            partition["restored_at_unix"] = time.time()
        if partition["statistics"]["drops"] == 0:
            raise RuntimeError("The partition dropped no packets")
        signed = None
        until = min(deadline, time.monotonic() + plan["recovery_seconds"])
        while signed is None:
            if time.monotonic() >= until:
                raise TimeoutError("The partitioned member did not sign again")
            infos = await common(list(range(count)), floor)
            floor = infos[0]["last"]["seqno"]
            checked, found = await check(infos, f"partition-back-{floor}")
            if checked["gen_utime"] > partition["restored_at_unix"]:
                signed = next((e for e in found if member in e["signers"]), None)
        partition["signed_after_restore"] = signed
        partition["rotation_after"], floor = await rotation(
            list(range(count)),
            floor,
            "partition-rotation",
            partition["restored_at_unix"],
            list(range(count)),
        )
        receipt["partition"] = partition
        save()

        # 4b. Whole-loopback loss, duplication and reordering.
        receipt["loopback"] = {}
        for mode in plan["loopback_impairments"]:
            phase = {"mode": mode, "netem": FAULT_MODES[mode], "commands": []}
            receipt["loopback"][mode] = phase
            owned = await impair_loopback(phase, mode, FAULT_MODES)
            try:
                phase["armed_at_unix"] = time.time()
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
                    if checked["gen_utime"] > phase["armed_at_unix"]:
                        phase["finalized_while_impaired"].extend(found)
            finally:
                phase["statistics"] = await restore_loopback(phase, owned)
                phase["restored_at_unix"] = time.time()
            if phase["statistics"]["packets"] == 0:
                raise RuntimeError(
                    "The loopback impairment carried no validator traffic"
                )
            if not phase["finalized_while_impaired"]:
                raise RuntimeError(f"No authenticated finality under {mode}")
            phase["rotation_after"], floor = await rotation(
                list(range(count)),
                floor,
                f"{mode}-back",
                phase["restored_at_unix"],
                list(range(count)),
            )
            save()

        # 4c. The adversary leader exits for good.
        survivors = [i for i in range(count) if i != adversary]
        leave = {"member": adversary}
        rust[adversary]["process"].send_signal(signal.SIGTERM)
        leave["signalled_at_unix"] = time.time()
        code = await asyncio.wait_for(rust[adversary]["process"].wait(), 30)
        exited.add(adversary)
        leave["exit_code"] = code
        leave["exited_at_unix"] = time.time()
        fresh = []
        end = time.monotonic() + plan["observe_seconds"]
        while time.monotonic() < end or len(
            {e["creator_member"] for e in fresh if e["candidate_kind"] == "ordinary"}
        ) < len(survivors):
            if time.monotonic() >= end + plan["recovery_seconds"]:
                raise TimeoutError(
                    "Survivors did not keep rotating after the leader exit"
                )
            infos = await common(survivors, floor)
            floor = infos[0]["last"]["seqno"]
            checked, found = await check(infos, f"exit-{floor}")
            if checked["gen_utime"] <= leave["exited_at_unix"]:
                continue
            if any(adversary in e["signers"] for e in found):
                raise RuntimeError("The exited member signed a final certificate")
            fresh.extend(found)
        leave["finalized_after_exit"] = fresh
        receipt["leader_exit"] = leave
        save()
    finally:
        receipt["ended_at_unix"] = time.time()
        save()

    # Judge everything from the members' own logs.
    native_texts = {f"cpp-{i}": node_text(i) for i in range(args.cpp_count)}
    rust_texts = {i: node_text(i) for i in rust}
    honest = plan["slow_member"]
    receipt["forgery_verdicts"] = judge_forgeries(
        receipt["forgeries_sent"],
        native_texts,
        verdict_text(honest),
        plan["forgery_spacing_seconds"],
    )
    resigned = receipt["resigned"]
    paths = log_paths()
    windows = {
        name: resigned_signature.window(
            path,
            resigned["log_offsets_before"][name],
            resigned["log_offsets_after"][name],
        )
        for name, path in paths.items()
    }
    native_windows = {k: v for k, v in windows.items() if k.startswith("cpp-")}
    honest_windows = {
        f"rust-{honest}": windows[f"rust-{honest}"] + windows[f"rust-{honest}-verdicts"]
    }
    resigned["verdicts"] = [
        resigned_signature.judge_vote(r, native_windows, honest_windows)
        if r["action"] == "resigned_vote"
        else resigned_signature.judge_certificate(
            r, native_windows, windows[f"rust-{honest}-verdicts"]
        )
        for r in resigned["sent"]
    ]
    captured = read_capture(
        capture_directory(root),
        resigned["capture"]["pid"],
        resigned["capture"]["session"]["session_id"],
    )
    resigned["workchain_canonical"] = resigned_signature.canonical_workchain(
        captured,
        [
            hashlib.sha256(f"n6-validator-id-{i}".encode()).hexdigest()
            for i in range(count)
        ],
        [
            r
            for r in resigned["sent"]
            if r["action"] == "resigned_vote" and r["workchain"] == 0
        ],
    )
    rust_vote_views = {i: rust_votes(text) for i, text in rust_texts.items()}
    receipt["certificate_first_verdicts"] = [
        judge_certificate_first(
            item["receipt"],
            native_texts,
            rust_vote_views,
            rust_texts[honest],
            verdict_text(honest),
        )
        for item in receipt["certificate_first"]
    ]
    receipt["late_invalid_verdicts"] = [
        judge_late_invalid(item["receipt"], native_texts, rust_texts, spw)
        for item in receipt["late_invalid"]
    ]
    orders = session_orders(entries)
    receipt["session_orders"] = {
        str(cc): {"session_id": base64.b64decode(sid).hex(), "order": order}
        for cc, (sid, order) in orders.items()
    }
    exit_windows = {}
    for name, text in native_texts.items():
        windows = exited_leader_windows(
            native_certificates(text),
            orders,
            adversary,
            spw,
            native_time(receipt["leader_exit"]["exited_at_unix"]),
        )
        if not windows:
            raise RuntimeError(
                f"{name} did not skip a whole window of the exited leader"
            )
        exit_windows[name] = windows
    receipt["leader_exit"]["skipped_windows"] = exit_windows
    leaked = [
        e
        for e in entries
        if e["candidate_hash"]
        in {v["receipt"]["invalid_candidate_hash"] for v in receipt["late_invalid"]}
        | {
            r["candidate_hash"]
            for r in receipt["forgeries_sent"]
            if r["candidate_hash"]
        }
    ]
    if leaked:
        raise RuntimeError("A forged or invalid candidate was finalized")
    resigned["masterchain_canonical"] = resigned_signature.canonical_masterchain(
        entries
    )
    receipt["schedule_checked_certificates"] = len(entries)
    write(directory / "schedule.json", entries)
    if any(digest(Path(name)) != expected for name, expected in artifacts.items()):
        raise RuntimeError("Adversary matrix artifact changed during validation")
    receipt.update(
        phase="completed",
        elapsed_seconds=time.monotonic() - started,
        completed_at_unix=time.time(),
    )
    save()
    return receipt


class Helpers:
    """The matrix helpers a declared case shares, by name."""

    def __init__(self, scope, **extra):
        self.__dict__.update(scope)
        self.__dict__.update(extra)


async def wire_fault_case(scope, plan):
    """The declared wire-fault case: healthy finality, the defective
    broadcasts, finality with every leader back, then the verdict."""
    m = Helpers(scope)
    receipt, directory = m.receipt, m.directory
    try:
        infos = await m.common(list(range(m.count)), 0)
        floor = infos[0]["last"]["seqno"]
        await m.check(infos, f"healthy-{floor}")
        m.floor = floor
        phase, floor = await exercise_wire_faults(m, plan)
    finally:
        receipt["ended_at_unix"] = time.time()
        m.save()
    paths = m.log_paths()
    before, after = phase["log_offsets_before"], phase["log_offsets_after"]
    segments = {
        name: segment(path, before[name], after[name]) for name, path in paths.items()
    }
    adversary = plan["adversary_member"]
    honest = plan["slow_member"]
    native_texts = {f"cpp-{i}": m.node_text(i) for i in range(m.args.cpp_count)}
    phase["verdict"] = judge_wire_faults(
        phase,
        plan,
        {name: segments[name] for name in native_texts},
        native_texts,
        segments[f"rust-{honest}"],
        segments[f"rust-{adversary}"],
        native_certificates,
        rust_votes,
        native_lines,
    )
    honest_blocks = {
        s["slot"]: s["honest_candidate_hash"]
        for s in phase["receipt"]["sent"]
        if not s["control"]
    }
    leaked = [
        e
        for e in m.entries
        if e["catchain_seqno"] == phase["receipt"]["catchain_seqno"]
        and e["candidate_kind"] == "ordinary"
        and e["slot"] in honest_blocks
        and e["candidate_hash"] != honest_blocks[e["slot"]]
    ]
    if leaked:
        raise RuntimeError(
            "A block other than the honest one was finalized in a defective slot"
        )
    receipt["schedule_checked_certificates"] = len(m.entries)
    write(directory / "schedule.json", m.entries)
    if any(digest(Path(name)) != expected for name, expected in m.artifacts.items()):
        raise RuntimeError("Wire-fault matrix artifact changed during validation")
    receipt.update(
        phase="completed",
        elapsed_seconds=time.monotonic() - m.started,
        completed_at_unix=time.time(),
    )
    m.save()
    return receipt
