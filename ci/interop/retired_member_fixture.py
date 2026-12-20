"""A retired member's invalid votes into the new group after a real set change.

The rotation fixture moves the committee from members 0-3 to members 0, 2, 4
and 5 through a key block. Rust member 3 is retired by that change: it stays in
the previous total set, so the native nodes and RTOS both keep it in the new
session's private overlay as a transport observer, without a validator index.
Its node, built with the isolated test feature, runs
`RTOS_TEST_ADVERSARY_CONTROL`; from its observer session of the new committee
it sends the new session's validators:

1. votes for new-session slots signed by its retired key over the new session;
2. votes signed by its retired key over the old session it belonged to;
3. certificates in which its retired key claims a new member's index, so that
   one forged entry lifts below-quorum valid signatures to the quorum;
4. a quorum of the new members' real keys signed over the old session.

Each message is judged from the logs of both native new-group members and both
honest Rust new-group members: every one refuses it (non-validator vote or bad
certificate, from the retired member's transport identity) and none obtains a
certificate for a forged candidate, so no attacked slot gets a second
certificate. Finality then continues: a masterchain block made after the last
message is checked by the native block checker, signed by the new committee
only and governed by the rotation key block.
"""

import asyncio
import base64
import hashlib
import json
import re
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
from role_matrix_fixture import ANSI, native_certificates, native_time

RETIRED_MEMBER = 3
NEW_NATIVE = [0, 4]
NEW_RUST = [2, 5]
SEED_LABEL = "n6-validator-seed-{}"
# The default suite every rotation-fixture validator is provisioned with.
RETIRED_ALGORITHM = 1
RETIRED_PLAN = {
    "cases": [
        ["old_key_vote", "notarize"],
        ["old_key_vote", "finalize"],
        ["old_key_vote", "skip"],
        ["old_session_vote", "notarize"],
        ["old_session_vote", "skip"],
        ["claimed_member_certificate", "notarize"],
        ["claimed_member_certificate", "finalize"],
        ["old_session_quorum", "finalize"],
    ],
    "slots_ahead": 12,
    # Above the five-second bad-signature ban both implementations apply to
    # the sender, so every case is judged on its own.
    "spacing_seconds": 7,
    "receipt_seconds": 30,
    "observe_seconds": 10,
    "budget_seconds": 420,
}
VOTE_CASES = {"old_key_vote", "old_session_vote"}
NATIVE_STAMP = re.compile(r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\]")
NATIVE_TAG = "[!valgroup(-1,8000000000000000).{}."
CREATED = re.compile(
    r"SESSION_LIFECYCLE: created shard=-1:8000000000000000 cc_seqno=(\d+) "
    r"session_id=([0-9a-f]{64}) "
)
OBSERVER = re.compile(
    r"SESSION_LIFECYCLE: create_observer shard=-1:8000000000000000 cc_seqno=(\d+) "
    r"session_id=([0-9a-f]{64}) local_key=(\S+)"
)
NATIVE_VOTE_REFUSAL = "Dropping vote from non-validator "
NATIVE_CERT_REFUSAL = "Dropping bad certificate from "
RUST_VOTE_REFUSAL = "dropping vote from non-validator transport "
RUST_CERT_REFUSAL = "on_certificate: REJECTED from source_idx=None"


def control_directory(root):
    return root / "retired-member" / "control"


def prepare_retired_control(root):
    """The retired member's control directory exists, empty and owned, first."""
    directory = control_directory(root)
    directory.mkdir(parents=True)
    return {"RTOS_TEST_ADVERSARY_CONTROL": str(directory.resolve())}


def public_seed(member):
    return hashlib.sha256(SEED_LABEL.format(member).encode()).hexdigest()


def sessions(text):
    """The retired member's own masterchain sessions: validator and observer."""
    observers = {
        session: {"catchain_seqno": int(cc), "local_key": key}
        for cc, session, key in OBSERVER.findall(text)
    }
    validators = {
        session: int(cc)
        for cc, session in CREATED.findall(text)
        if session not in observers
    }
    return validators, observers


def select_sessions(text):
    """The newest observer session and the validator session it replaced."""
    validators, observers = sessions(text)
    if not observers:
        return None
    new, observed = max(observers.items(), key=lambda item: item[1]["catchain_seqno"])
    older = [
        (cc, session)
        for session, cc in validators.items()
        if cc < observed["catchain_seqno"]
    ]
    if not older:
        raise RuntimeError("The retired member never ran a validator session")
    old_cc, old = max(older)
    return {
        "new_session_id": new,
        "new_catchain_seqno": observed["catchain_seqno"],
        "observer_local_key": observed["local_key"],
        "old_session_id": old,
        "old_catchain_seqno": old_cc,
    }


def key_forms(local_key):
    """The base64 Rust spelling of a transport id and the native hex spelling."""
    raw = base64.b64decode(local_key)
    if len(raw) != 32:
        raise RuntimeError("The observer transport id is not 32 bytes")
    return {local_key, raw.hex(), raw.hex().upper()}


def native_rows(text, needle, catchain_seqno, start, end):
    rows = []
    tag = NATIVE_TAG.format(catchain_seqno)
    for line in ANSI.sub("", text).splitlines():
        if needle not in line or tag not in line:
            continue
        stamp = NATIVE_STAMP.search(line)
        if stamp and start <= stamp.group(1) < end:
            source = line.split(needle, 1)[1].split()[0] if needle in line else ""
            rows.append(
                {"time": stamp.group(1), "line": line.strip(), "source": source}
            )
    return rows


def rust_rows(window, needle, session_hex):
    """Rust log lines of one case. The rotation fixture's Rust log carries no
    timestamps, so a case's window is the log text written between sending it
    and sending the next one."""
    rows = []
    for line in window.splitlines():
        if needle not in line or session_hex not in line:
            continue
        source = line.split(needle, 1)[1].split()[0] if needle.endswith(" ") else ""
        rows.append({"line": line.strip(), "source": source})
    return rows


def forged_mentions(text, candidate_hash, refusal):
    """Lines naming a forged candidate other than its own refusal."""
    if candidate_hash is None:
        return []
    forms = {
        candidate_hash,
        candidate_hash.upper(),
        base64.b64encode(bytes.fromhex(candidate_hash)).decode(),
    }
    return [
        line.strip()
        for line in ANSI.sub("", text).splitlines()
        if any(form in line for form in forms) and refusal not in line
    ]


class RetiredVerdictError(RuntimeError):
    """Some new-group member did not refuse, or acted on, a retired message.
    Carries every case's verdict so the evidence names each failure."""

    def __init__(self, problems, verdicts):
        super().__init__("; ".join(problems))
        self.problems = problems
        self.verdicts = verdicts


def judge(receipts, chosen, native_texts, rust_texts, rust_windows, spacing):
    """Every message refused by every new-group member, none accepted.

    `rust_windows[name][k]` is the Rust log text written while case `k` was
    the latest one sent; native logs are windowed by their own timestamps."""
    retired_forms = key_forms(chosen["observer_local_key"])
    cc = chosen["new_catchain_seqno"]
    session = chosen["new_session_id"]
    verdicts = []
    problems = []
    for position, receipt in enumerate(receipts):
        vote = receipt["case"] in VOTE_CASES
        if (receipt["message"] == "vote") != vote:
            raise RuntimeError("A retired case sent the wrong message kind")
        label = f"{receipt['case']} {receipt['vote']}"
        start = native_time(receipt["sent_at_unix_ms"] / 1000)
        end = native_time(receipt["sent_at_unix_ms"] / 1000 + spacing)
        native_needle = NATIVE_VOTE_REFUSAL if vote else NATIVE_CERT_REFUSAL
        rust_needle = RUST_VOTE_REFUSAL if vote else RUST_CERT_REFUSAL
        verdict = {
            "sequence": receipt["sequence"],
            "case": receipt["case"],
            "vote": receipt["vote"],
            "message": receipt["message"],
            "slot": receipt["slot"],
            "candidate_hash": receipt["candidate_hash"],
            "claimed_weight": receipt["claimed_weight"],
            "valid_distinct_weight": receipt["valid_distinct_weight"],
            "quorum_weight": receipt["quorum_weight"],
            "native": {},
            "rust": {},
        }
        for name, text in native_texts.items():
            refused = native_rows(text, native_needle, cc, start, end)
            if len(refused) != 1:
                problems.append(f"{name} logged {len(refused)} refusals of {label}")
            if any(row["source"] not in retired_forms for row in refused):
                problems.append(f"{name} refused a message from another source ({label})")
            obtained = [
                row
                for row in native_certificates(text)
                if row["catchain_seqno"] == cc
                and row["slot"] == receipt["slot"]
                and row["kind"] in ("notarize", "finalize")
            ]
            forged = [
                row for row in obtained if row["candidate_hash"] == receipt["candidate_hash"]
            ]
            hashes = {
                (row["kind"], row["candidate_hash"]) for row in obtained
            }
            if forged:
                problems.append(f"{name} obtained a certificate for a forged candidate ({label})")
            if len({h for kind, h in hashes}) > 1:
                problems.append(f"{name} certified two candidates in an attacked slot ({label})")
            mentions = forged_mentions(text, receipt["candidate_hash"], native_needle)
            if mentions:
                problems.append(f"{name} acted on a forged candidate ({label}): {mentions[:3]}")
            verdict["native"][name] = {
                "refusals": [row["line"] for row in refused],
                "slot_certificates": obtained,
                "forged_mentions": mentions,
            }
        for name, text in rust_texts.items():
            refused = rust_rows(rust_windows[name][position], rust_needle, session)
            if len(refused) != 1:
                problems.append(f"{name} logged {len(refused)} refusals of {label}")
            if vote and any(row["source"] not in retired_forms for row in refused):
                problems.append(f"{name} refused a vote from another source ({label})")
            mentions = forged_mentions(text, receipt["candidate_hash"], rust_needle)
            if mentions:
                problems.append(f"{name} acted on a forged candidate ({label}): {mentions[:3]}")
            verdict["rust"][name] = {
                "refusals": [row["line"] for row in refused],
                "forged_mentions": mentions,
            }
        verdicts.append(verdict)
    if problems:
        raise RetiredVerdictError(problems, verdicts)
    return verdicts


async def exercise_retired_member(
    args,
    root,
    nodes,
    endpoints,
    lite_configs,
    rust_nodes,
    zero,
    governing,
    checkpoint,
    artifacts,
):
    from rotation_fixture import SUCCESSOR, member_id

    plan = RETIRED_PLAN
    directory = root / "retired-member"
    control = control_directory(root)
    rust = {node["index"]: node for node in rust_nodes}
    retired = rust[RETIRED_MEMBER]
    started = time.monotonic()
    deadline = started + plan["budget_seconds"]
    processes = {}
    for index, node in enumerate(nodes):
        pid = rust[index]["process"].pid if index in rust else node.process_id
        processes[str(index)] = {
            "pid": pid,
            "start_ticks": Path(f"/proc/{pid}/stat").read_text().split()[21],
        }
    receipt = {
        "phase": "waiting_for_observer_session",
        "plan": plan,
        "retired_member": RETIRED_MEMBER,
        "successor_members": SUCCESSOR,
        "processes": processes,
        "before": checkpoint["block"],
        "manual_database_repair": False,
    }

    def save():
        write(directory / "receipt.json", receipt)

    def audit():
        if time.monotonic() >= deadline:
            raise TimeoutError("Retired-member phase exceeded its declared budget")
        for item in processes.values():
            path = Path(f"/proc/{item['pid']}/stat")
            if not path.exists() or path.read_text().split()[21] != item["start_ticks"]:
                raise RuntimeError("An original validator process changed or exited")
        failures = sorted(p.name for p in control.glob("failure-*.json"))
        if failures:
            raise RuntimeError(f"Retired-member control failed: {failures}")

    def rust_text(index):
        return (rust[index]["directory"] / "node.log").read_text(errors="replace")

    def native_text(index):
        return (Path(nodes[index].directory) / "log").read_text(errors="replace")

    save()
    chosen = None
    while chosen is None:
        audit()
        chosen = select_sessions(rust_text(RETIRED_MEMBER))
        if chosen is None:
            await asyncio.sleep(0.5)
    # Every new-group member runs the session the retired member observes.
    while True:
        audit()
        honest = {
            index: chosen["new_session_id"] in rust_text(index) for index in NEW_RUST
        }
        native = {
            index: NATIVE_TAG.format(chosen["new_catchain_seqno"]) in native_text(index)
            for index in NEW_NATIVE
        }
        if all(honest.values()) and all(native.values()):
            break
        await asyncio.sleep(0.5)
    if chosen["old_session_id"] == chosen["new_session_id"]:
        raise RuntimeError("The retired member's old and new sessions coincide")
    receipt.update(phase="sending", sessions=chosen)
    save()

    seeds = [public_seed(RETIRED_MEMBER)] + [public_seed(i) for i in SUCCESSOR]
    sent = []
    # Byte offsets of each honest Rust log at every case boundary.
    offsets = {index: [] for index in NEW_RUST}

    def mark():
        for index in NEW_RUST:
            offsets[index].append((rust[index]["directory"] / "node.log").stat().st_size)

    for sequence, (case, vote) in enumerate(plan["cases"], 1):
        audit()
        mark()
        command = {
            "schema": 1,
            "sequence": sequence,
            "session_id": chosen["new_session_id"],
            "signer_seeds": seeds,
            "outsider_seed": None,
            "old_session_id": chosen["old_session_id"],
            "retired_algorithm": RETIRED_ALGORITHM,
            "action": {
                "retired_member": {
                    "case": case,
                    "vote": vote,
                    "slots_ahead": plan["slots_ahead"],
                }
            },
        }
        path = control / f"command-{sequence:04}.json"
        temporary = control / f".command-{sequence:04}.json"
        temporary.write_text(json.dumps(command))
        temporary.rename(path)
        receipt_path = control / f"receipt-{sequence:04}.json"
        waited = time.monotonic() + plan["receipt_seconds"]
        while not receipt_path.exists():
            audit()
            if time.monotonic() >= waited:
                raise TimeoutError(f"No receipt for retired case {sequence}")
            await asyncio.sleep(0.1)
        item = json.loads(receipt_path.read_text())
        if (
            item.get("sequence") != sequence
            or item.get("case") != case
            or item.get("vote") != vote
            or item.get("session_id") != chosen["new_session_id"]
            or item.get("local_index") is not None
        ):
            raise RuntimeError("Retired receipt differs from its command")
        sent.append(item)
        receipt["sent"] = sent
        save()
        await asyncio.sleep(plan["spacing_seconds"])
    await asyncio.sleep(plan["observe_seconds"])
    mark()
    last_sent = max(item["sent_at_unix_ms"] for item in sent) / 1000

    receipt["phase"] = "judging"
    save()
    native_texts = {f"cpp-{i}": native_text(i) for i in NEW_NATIVE}
    rust_texts = {}
    rust_windows = {}
    for index in NEW_RUST:
        data = (rust[index]["directory"] / "node.log").read_bytes()
        bounds = offsets[index]
        rust_texts[f"rust-{index}"] = data.decode(errors="replace")
        rust_windows[f"rust-{index}"] = [
            data[bounds[k] : bounds[k + 1]].decode(errors="replace")
            for k in range(len(sent))
        ]
    receipt["rust_log_offsets"] = {f"rust-{i}": offsets[i] for i in NEW_RUST}
    try:
        receipt["verdicts"] = judge(
            sent,
            chosen,
            native_texts,
            rust_texts,
            rust_windows,
            plan["spacing_seconds"],
        )
    except RetiredVerdictError as error:
        receipt.update(phase="not_refused", verdicts=error.verdicts, problems=error.problems)
        save()
        raise
    save()

    # The new group keeps finalizing: a block made after the last message,
    # applied identically by all six nodes and certified by the new committee.
    receipt["phase"] = "waiting_for_finality"
    save()
    histories = [{} for _ in nodes]
    floor = checkpoint["block"]["seqno"]
    while True:
        audit()
        replies = await asyncio.gather(
            *(asyncio.to_thread(rpc, url, "getMasterchainInfo") for url in endpoints),
            return_exceptions=True,
        )
        for index, value in enumerate(replies):
            if isinstance(value, BaseException):
                continue
            if identity(value["init"]) != identity(zero):
                raise RuntimeError("An endpoint moved to another Genesis")
            histories[index][identity(value["last"])] = value
            if len(histories[index]) > 512:
                del histories[index][next(iter(histories[index]))]
        shared = set.intersection(*(set(history) for history in histories))
        newer = [key for key in shared if key[2] > floor]
        if not newer:
            await asyncio.sleep(0.2)
            continue
        key = max(newer, key=lambda key: key[2])
        floor = key[2]
        infos = {i: histories[i][key] for i in range(len(nodes))}
        if len({value["state_root_hash"] for value in infos.values()}) != 1:
            raise RuntimeError("Nodes disagree on the applied state after the attack")
        target = directory / f"finality-{floor}"
        target.mkdir()
        block_id = infos[0]["last"]
        proof = await cpp_certificate(args.snapshot, nodes[0], zero, block_id, target)
        sample = {
            "zerostate": zero,
            "reference": infos[0],
            "comparison": infos[2],
            "all_references": {str(i): v for i, v in infos.items()},
            "block": await cpp_block(args.snapshot, nodes[0], block_id, target),
            "masterchain_state": await native_state(
                args.snapshot, lite_configs[0], "cpp-0", block_id, target / "mc-state"
            ),
            "certificates": [proof],
            "governing_key_block": {**governing, "certificates": [proof]},
        }
        write(target / "sample.json", sample)
        await child_checked(
            [args.block_checker, target / "sample.json", target / "checked.json"],
            target / "checker.log",
        )
        checked = json.loads((target / "checked.json").read_text())
        members = {m["validator_id"] for m in checked["configuration"]["current"]["members"]}
        if members != {member_id(i) for i in SUCCESSOR}:
            raise RuntimeError("The post-attack checkpoint changed the committee")
        if not checked["verified_governing_key_blocks"] or checked["key_block"]:
            raise RuntimeError("The post-attack checkpoint lacks successor finality")
        if checked["gen_utime"] <= last_sent:
            continue
        signers = set()
        for certificate in checked["verified_final_certificates"]:
            signers.update(certificate["validator_ids"])
        if not signers or not signers <= {member_id(i) for i in SUCCESSOR}:
            raise RuntimeError("A post-attack certificate names a non-member signer")
        if member_id(RETIRED_MEMBER) in signers:
            raise RuntimeError("The retired member signed a post-attack certificate")
        receipt.update(
            after=checked["block"],
            after_gen_utime=checked["gen_utime"],
            after_signers=sorted(signers),
            after_sample=str(target),
            masterchain_blocks_since=checked["block"]["seqno"]
            - checkpoint["block"]["seqno"],
        )
        break
    audit()
    for filename, expected in artifacts.items():
        if digest(Path(filename)) != expected:
            raise RuntimeError("Retired-member phase changed an executable or input")
    receipt.update(
        phase="refused",
        elapsed_seconds=time.monotonic() - started,
        cases=len(sent),
        all_refused_by_native_and_rust=True,
        forged_certificates_obtained=0,
        new_group_finality_continued=True,
        same_processes=True,
    )
    save()
    return receipt
