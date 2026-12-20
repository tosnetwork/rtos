"""Signer admission of the isolated test profile in a live mixed network.

The isolated test build (`isolated-consensus-signing`) signs only with the
consensus key a node custodies, exactly as the production build does. An
isolated signing profile on disk (a per-session `isolated-signing.json` or the
shared `isolated-signing-schedule.json` beside the session namespaces) never
chooses a signer: beside custody the session factory refuses to choose, and a
build without the isolated capability refuses the profile outright.

On a role-matrix Genesis (two native and two Rust members, weights 20/30/25/15,
quorum 60 of 90) one Rust member goes through five phases. Who signed is read
only from authenticated finality: each sampled masterchain head is proven final
by the native lite client and its final certificate is verified by the block
checker against the session's validator set, so signers are validator
identities, never log claims.

1. baseline: the isolated build with custody only signs final certificates;
2. planted, isolated build: the member is stopped by the stop signal, a schedule
   file is planted beside its namespaces and the same binary restarts on the
   same database. It must log the refusal, keep running, and sign no final
   certificate of a head produced after it settled, while the other three
   keep finalizing for the declared window;
3. removed: the planted file is moved into the evidence directory and the
   running process must sign again (the group is retried, never fenced);
4. planted, production build: the default production binary restarts on the
   same database with the profile planted again and must refuse it the same way;
5. production build with custody only: the profile is moved away again and the
   production binary must sign final certificates in the mixed network. It
   keeps running and is stopped normally with the other members.

Catchain sessions rotate while this runs: the shared schedule file covers every
session created meanwhile, and every phase records the sessions it saw.
"""

import asyncio
import base64
import hashlib
import json
import os
import signal
import time
from pathlib import Path

from mixed_matrix import (
    child_checked,
    cpp_block,
    cpp_certificate,
    identity,
    native_state,
    rpc,
    state_ttl_args,
    write,
)
from network_faults import require_namespace
from quorum_profile import (
    check_committee_weights,
    matrix_committee_size,
    matrix_weights,
    quorum_threshold,
)

ISOLATED_ADMISSION_PLAN = {
    "member": 3,
    "settle_seconds": 4,
    "observe_seconds": 12,
    "minimum_heads": 3,
    "recovery_seconds": 120,
    "phase_budget_seconds": 900,
}
ADMISSION_WEIGHTS = {0: 20, 1: 30, 2: 25, 3: 15}
SCHEDULE_FILE = "isolated-signing-schedule.json"
BESIDE_CUSTODY = "refusing to choose between them"
OTHER_CASES = (
    "threshold_fault",
    "observer_budget",
    "weighted_quorum_pause",
    "initial_probe_pause",
    "private_observer",
    "role_matrix",
    "adversary_matrix",
    "weighted_group",
    "performance_window",
    "protocol_entry",
)


def isolated_admission_plan(profile, cpp_count):
    plan = profile.get("isolated_admission")
    if plan is None:
        return None
    if matrix_committee_size(profile, cpp_count) != 4 or cpp_count != 2:
        raise ValueError("Isolated admission requires two native and two Rust members")
    if matrix_weights(profile, cpp_count) != ADMISSION_WEIGHTS:
        raise ValueError("Isolated admission requires the declared 20/30/25/15 weights")
    if plan != ISOLATED_ADMISSION_PLAN:
        raise ValueError("Isolated admission differs from the declared case")
    if any(profile.get(key) is not None for key in OTHER_CASES):
        raise ValueError("Isolated admission must be a separate declared case")
    total = sum(ADMISSION_WEIGHTS.values())
    if total - ADMISSION_WEIGHTS[plan["member"]] < quorum_threshold(total):
        raise ValueError("The refusing member must leave a live quorum")
    if plan["member"] < cpp_count:
        raise ValueError("The admission member must be a Rust node")
    return json.loads(json.dumps(plan))


def member_id(index):
    return base64.b64encode(
        hashlib.sha256(f"n6-validator-id-{index}".encode()).digest()
    ).decode()


def final_signers(checked, member_of, quorum):
    """The members whose signatures the block checker verified on the head's
    final certificate: distinct, committee members only, a weighted quorum."""
    rows = []
    for cert in checked["verified_final_certificates"]:
        ids = cert["validator_ids"]
        weight = {m["validator_id"]: m["weight"] for m in cert["session_validators"]}
        if (
            len(set(ids)) != len(ids)
            or not set(ids) <= set(member_of)
            or cert["verified_weight"] != sum(weight[v] for v in ids)
            or cert["verified_weight"] < quorum
        ):
            raise RuntimeError("A verified final certificate is not a distinct quorum")
        rows.append(
            {
                "seqno": checked["block"]["seqno"],
                "gen_utime": checked["gen_utime"],
                "catchain_seqno": checked["gen_catchain_seqno"],
                "session_id": cert["session_id"],
                "slot": cert["slot"],
                "signers": sorted(member_of[v] for v in ids),
                "verified_weight": cert["verified_weight"],
            }
        )
    if not rows:
        raise RuntimeError("A finalized masterchain head carried no final certificate")
    return rows


def judge_held_out(rows, member, since, minimum):
    """Heads produced after `since` finalized without the member."""
    after = [row for row in rows if row["gen_utime"] > since]
    if len({row["seqno"] for row in after}) < minimum:
        raise RuntimeError("Too few finalized heads while the member refused")
    signed = [row for row in after if member in row["signers"]]
    if signed:
        raise RuntimeError(f"The member signed MC{signed[0]['seqno']} beside a profile")
    return after


def refusal_lines(text):
    return [line.strip() for line in text.splitlines() if BESIDE_CUSTODY in line]


async def exercise_isolated_admission(
    args,
    root,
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
    plan = isolated_admission_plan(profile, args.cpp_count)
    member = plan["member"]
    count = matrix_committee_size(profile, args.cpp_count)
    weights = matrix_weights(profile, args.cpp_count)
    quorum = quorum_threshold(sum(weights.values()))
    member_of = {member_id(i): i for i in range(count)}
    survivors = [i for i in range(count) if i != member]
    node = next(n for n in rust_nodes if n["index"] == member)
    directory = root / "isolated-admission"
    directory.mkdir()
    parent = node["directory"] / "node_db/catchains/consensus/v2"
    started = time.monotonic()
    deadline = started + plan["phase_budget_seconds"]
    receipt = {
        "phase": "starting",
        "plan": plan,
        "namespace": namespace,
        "member": member,
        "isolated_binary": str(args.rust_node),
        "production_binary": str(args.production_rust_node),
        "schedule_path": str(parent / SCHEDULE_FILE),
        "phases": {},
    }
    floor = 0
    samples = 0

    def save():
        write(directory / "receipt.json", receipt)

    def budget():
        if time.monotonic() >= deadline:
            raise TimeoutError("Isolated admission exceeded its declared phase budget")

    def require_alive(label):
        if node["process"].returncode is not None:
            raise RuntimeError(
                f"The member exited {node['process'].returncode} in {label}"
            )

    async def common():
        """The newest masterchain head every survivor applied, above the floor."""
        nonlocal floor
        while True:
            budget()
            values = await asyncio.gather(
                *(
                    asyncio.to_thread(rpc, endpoints[i], "getMasterchainInfo")
                    for i in survivors
                ),
                return_exceptions=True,
            )
            infos = {
                i: value
                for i, value in zip(survivors, values)
                if not isinstance(value, BaseException)
            }
            if len(infos) == len(survivors):
                if any(identity(v["init"]) != identity(zero) for v in infos.values()):
                    raise RuntimeError("An endpoint changed Genesis")
                heads = {identity(v["last"]) for v in infos.values()}
                if len(heads) == 1 and infos[survivors[0]]["last"]["seqno"] > floor:
                    if len({v["state_root_hash"] for v in infos.values()}) != 1:
                        raise RuntimeError("Applied states differ across survivors")
                    floor = infos[survivors[0]]["last"]["seqno"]
                    return infos
            await asyncio.sleep(0.2)

    async def sample(label):
        """One authenticated head: native finality proof, block and state, and
        the block checker's verified final certificate."""
        nonlocal samples
        infos = await common()
        samples += 1
        target = directory / f"{label}-{floor}"
        target.mkdir()
        block_id = infos[survivors[0]]["last"]
        proof = await cpp_certificate(
            args.snapshot, cpp_nodes[0], zero, block_id, target
        )
        document = {
            "zerostate": zero,
            "reference": infos[survivors[0]],
            "comparison": infos[survivors[1]],
            "all_references": {str(i): v for i, v in infos.items()},
            "block": await cpp_block(args.snapshot, cpp_nodes[0], block_id, target),
            "masterchain_state": await native_state(
                args.snapshot, lite_configs[0], "0", block_id, target / "mc-state"
            ),
            "certificates": [proof],
            "governing_zerostate_boc": genesis_boc,
        }
        write(target / "sample.json", document)
        await child_checked(
            [args.block_checker, target / "sample.json", target / "checked.json"],
            target / "checker.log",
        )
        checked = json.loads((target / "checked.json").read_text())
        check_committee_weights(checked, weights, member_id)
        rows = final_signers(checked, member_of, quorum)
        for row in rows:
            row["sample"] = target.name
        return rows

    async def launch(binary, log_name):
        log = (node["directory"] / log_name).open("w")
        try:
            process = await asyncio.create_subprocess_exec(
                str(binary),
                "--configs",
                str(node["directory"]),
                "--zerostate",
                str(node["directory"] / "zero"),
                "--initial-sync-disabled",
                *state_ttl_args(args),
                cwd=node["directory"],
                stdout=log,
                stderr=log,
                env={**os.environ, "TOKIO_WORKER_THREADS": "2"},
                start_new_session=True,
            )
        finally:
            log.close()
        node["process"] = process
        node["start_ticks"] = Path(f"/proc/{process.pid}/stat").read_text().split()[21]
        return {
            "pid": process.pid,
            "binary": str(binary),
            "log": log_name,
            "started_at_unix": time.time(),
        }

    async def stop():
        process = node["process"]
        process.send_signal(signal.SIGTERM)
        code = await asyncio.wait_for(process.wait(), 30)
        if code not in (0, -signal.SIGTERM):
            raise RuntimeError(f"Admission member stopped with {code}")
        return code

    def plant(label):
        if not parent.is_dir():
            raise RuntimeError("The member has no session namespace directory")
        path = parent / SCHEDULE_FILE
        temporary = parent / f".{SCHEDULE_FILE}"
        temporary.write_text(
            json.dumps(
                {"schema": 1, "planted_by": "isolated-admission", "label": label}
            )
        )
        os.replace(temporary, path)
        return {
            "path": str(path),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "planted_at_unix": time.time(),
        }

    def unplant(label):
        target = directory / f"planted-{label}.json"
        os.replace(parent / SCHEDULE_FILE, target)
        if (parent / SCHEDULE_FILE).exists():
            raise RuntimeError("The planted profile is still in place")
        return {"moved_to": str(target), "removed_at_unix": time.time()}

    async def wait_signed(since, label):
        """An authenticated head produced after `since` that the member signed."""
        until = min(deadline, time.monotonic() + plan["recovery_seconds"])
        seen = []
        while True:
            require_alive(label)
            rows = await sample(label)
            seen.extend(rows)
            signed = [
                r for r in rows if r["gen_utime"] > since and member in r["signers"]
            ]
            if signed:
                return {
                    "first_signed": signed[0],
                    "heads_sampled": len(seen),
                    "sessions": sorted({r["catchain_seqno"] for r in seen}),
                }
            if time.monotonic() >= until:
                raise TimeoutError(f"The member did not sign during {label}")

    async def wait_refused(log_name, label):
        until = min(deadline, time.monotonic() + plan["recovery_seconds"])
        path = node["directory"] / log_name
        while True:
            budget()
            lines = refusal_lines(path.read_text(errors="replace"))
            if lines:
                return lines
            require_alive(label)
            if time.monotonic() >= until:
                raise TimeoutError(f"No refusal of the planted profile in {label}")
            await asyncio.sleep(0.5)

    async def held_out(log_name, label):
        """After settling, the declared window of authenticated heads finalized
        without the member, while it stays alive and refusing."""
        refused = await wait_refused(log_name, label)
        await asyncio.sleep(plan["settle_seconds"])
        since = int(time.time())
        end = time.monotonic() + plan["observe_seconds"]
        rows = []
        while (
            time.monotonic() < end
            or len({r["seqno"] for r in rows}) < plan["minimum_heads"]
        ):
            require_alive(label)
            rows.extend(r for r in await sample(label) if r["gen_utime"] > since)
        after = judge_held_out(rows, member, since, plan["minimum_heads"])
        require_alive(label)
        text = (node["directory"] / log_name).read_text(errors="replace")
        return {
            "refusals": len(refusal_lines(text)),
            "first_refusal": refused[0],
            "held_out_since_unix": since,
            "finalized_without_member": [
                {k: r[k] for k in ("seqno", "gen_utime", "catchain_seqno", "signers")}
                for r in after
            ],
            "sessions": sorted({r["catchain_seqno"] for r in after}),
            "member_alive": True,
        }

    save()
    try:
        # 1. Baseline: the isolated build signs with custody only.
        receipt["phases"]["baseline"] = await wait_signed(0, "baseline")
        save()

        # 2. A planted profile beside custody, isolated build.
        phase = {"stop_code": await stop()}
        phase["planted"] = plant("isolated")
        phase["process"] = await launch(args.rust_node, "node-isolated-profile.log")
        phase.update(await held_out("node-isolated-profile.log", "isolated-planted"))
        receipt["phases"]["isolated_planted"] = phase
        save()

        # 3. The profile is moved away; the same process signs again.
        phase = {"removed": unplant("isolated")}
        phase.update(await wait_signed(int(time.time()), "isolated-removed"))
        if (
            node["process"].pid
            != receipt["phases"]["isolated_planted"]["process"]["pid"]
        ):
            raise RuntimeError("The member was replaced instead of re-admitted")
        phase["same_process"] = True
        receipt["phases"]["isolated_removed"] = phase
        save()

        # 4. The production build refuses the planted profile.
        phase = {"stop_code": await stop()}
        phase["planted"] = plant("production")
        phase["process"] = await launch(
            args.production_rust_node, "node-production-profile.log"
        )
        phase.update(
            await held_out("node-production-profile.log", "production-planted")
        )
        receipt["phases"]["production_planted"] = phase
        save()

        # 5. The production build with custody only signs in the mixed network.
        phase = {"stop_code": await stop(), "removed": unplant("production")}
        phase["process"] = await launch(
            args.production_rust_node, "node-production.log"
        )
        phase.update(await wait_signed(int(time.time()), "production-custody"))
        text = (node["directory"] / "node-production.log").read_text(errors="replace")
        if refusal_lines(text):
            raise RuntimeError("The production build refused without a planted profile")
        receipt["phases"]["production_custody"] = phase
        save()
        for path, expected in artifacts.items():
            if hashlib.sha256(Path(path).read_bytes()).hexdigest() != expected:
                raise RuntimeError("An admission artifact changed during the run")
        receipt.update(
            phase="completed",
            authenticated_heads=samples,
            elapsed_seconds=time.monotonic() - started,
            completed_at_unix=time.time(),
        )
    finally:
        receipt["ended_at_unix"] = time.time()
        save()
    return receipt


class IsolatedAdmissionRestart:
    """The same refusal across committee replacement, on the rotation fixture.

    The interrupted successor's original database is reopened with the shared
    schedule planted beside its session namespaces, so every session the
    restarted node creates for the successor committee sees it. The node must
    refuse to choose between the profile and custody and keep running for the
    declared hold; the profile is then moved away and the rotation fixture's own
    acceptance requires the member to vote in an authenticated certificate and
    to lead again, which this hook checks happened only after the removal.
    """

    HOLD_SECONDS = 12

    def __init__(self, args, root, node):
        self.node = node
        self.directory = root / "recovery-isolated-admission"
        self.directory.mkdir()
        self.parent = node["directory"] / "node_db/catchains/consensus/v2"
        self.started = time.monotonic()
        self.deadline = self.started + args.recovery_timeout + 2 * self.HOLD_SECONDS
        self.planted = False
        self.receipt = {
            "phase": "prepared",
            "member": args.interrupt_rust_member,
            "schedule_path": str(self.parent / SCHEDULE_FILE),
            "hold_seconds": self.HOLD_SECONDS,
        }
        self.save()

    def save(self):
        self.receipt["elapsed_seconds"] = time.monotonic() - self.started
        write(self.directory / "receipt.json", self.receipt)

    async def arm(self):
        self.receipt["phase"] = "armed"
        self.save()

    async def after_interruption(self):
        if not self.parent.is_dir():
            raise RuntimeError(
                "The interrupted member has no session namespace directory"
            )
        temporary = self.parent / f".{SCHEDULE_FILE}"
        temporary.write_text(
            json.dumps({"schema": 1, "planted_by": "isolated-admission-restart"})
        )
        os.replace(temporary, self.parent / SCHEDULE_FILE)
        self.planted = True
        self.receipt.update(phase="planted", planted_at_unix=time.time())
        self.save()

    def survivor(self, survivor):
        self.receipt["survivor_checkpoint"] = survivor["block"]

    def environment(self):
        return None

    async def after_restart(self, node):
        log = node["directory"] / "node-restart.log"
        while True:
            if time.monotonic() >= self.deadline:
                raise TimeoutError(
                    "The restarted member never refused the planted profile"
                )
            if node["process"].returncode is not None:
                raise RuntimeError("The restarted member exited instead of refusing")
            lines = refusal_lines(log.read_text(errors="replace"))
            if lines:
                break
            await asyncio.sleep(0.5)
        self.receipt.update(first_refusal=lines[0], refused_at_unix=time.time())
        await asyncio.sleep(self.HOLD_SECONDS)
        if node["process"].returncode is not None:
            raise RuntimeError("The restarted member exited while refusing")
        text = log.read_text(errors="replace")
        target = self.directory / "planted-schedule.json"
        os.replace(self.parent / SCHEDULE_FILE, target)
        self.planted = False
        self.receipt.update(
            phase="removed",
            refusals_during_hold=len(refusal_lines(text)),
            refused_sessions=sorted(
                {
                    line.split("session ", 1)[1].split(":", 1)[0]
                    for line in text.splitlines()
                    if "Cannot start group" in line
                    and BESIDE_CUSTODY in line
                    and "session " in line
                }
            ),
            moved_to=str(target),
            removed_at_unix=time.time(),
            member_alive=True,
        )
        self.save()

    async def complete(self, recovered):
        vote = recovered.get("vote")
        if not vote:
            raise RuntimeError("The re-admitted member never voted")
        checked = Path(vote["sample_directory"]) / "checked.json"
        candidates = [checked] + sorted(
            Path(vote["sample_directory"]).glob("checked*.json")
        )
        utime = None
        for path in candidates:
            if path.is_file():
                utime = json.loads(path.read_text()).get("gen_utime")
                if utime is not None:
                    break
        if utime is None or utime < int(self.receipt["removed_at_unix"]):
            raise RuntimeError(
                "The member's recovered vote predates the profile removal"
            )
        self.receipt.update(
            phase="completed",
            readmitted_vote=vote,
            readmitted_vote_gen_utime=utime,
            recovered_leaders=sorted(recovered.get("leaders", {})),
        )
        self.save()

    def close(self):
        if self.planted and (self.parent / SCHEDULE_FILE).exists():
            os.replace(
                self.parent / SCHEDULE_FILE, self.directory / "planted-at-close.json"
            )
            self.planted = False
