"""Defective RaptorQ/FEC and compressed-candidate broadcasts on one mixed committee.

The second declared case of the adversary matrix (`adversary_fixture.py`): two
native and two Rust validators with the 20/30/25/15 weights share one
masterchain session. Rust member 3, built with the `wire-fault-injection` test
feature, withholds its next leader windows and sends, in place of each own
candidate, one defective broadcast for that slot, so every receiver meets each
defect in a slot whose leader it is:

- crafted two-step FEC broadcasts carrying the honest candidate: corrupted
  symbols, a part as large as the data, empty parts, symbol ids from the
  member count up, a declared size one byte short, more source symbols than
  one RaptorQ block holds, and declared sizes over the authorized broadcast
  size and negative;
- candidate broadcasts whose compressed `validatorSession.Candidate` is
  defective: declared sizes over the limit or negative, LZ4 bombs expanding
  to 64 times the decompression limit, a size mismatch, a truncated stream,
  data that is not a BOC, compressed data over the limit, the second
  compressed carrier over the limit, as a bomb and with an unknown algorithm,
  and an uncompressed candidate.

Every window starts with a control the same carriers deliver intact (the
honest candidate as a crafted FEC broadcast, through the raw candidate path,
and re-compressed with the second carrier), which every member must accept.

Judged from each member's own log segment of the phase: each native node
refuses each defect with its own reason (or, for the two declared sizes its
overlay authorizes no sender for, silently at the source check), the honest
Rust member refuses the same input with the same check, no defective slot is
notarized or finalized, every control is received and notarized, all original
processes stay alive, peak memory grows less than the declared bound (the
bombs would exceed it twice over), and authenticated finality resumes with
every leader.
"""

import base64
import re
from pathlib import Path

CONTROLS = ["fec_valid", "candidate_valid", "boc_v2_valid"]
WIRE_FAULTS = [
    "fec_corrupt_symbols",
    "fec_part_not_smaller_than_data",
    "fec_empty_part",
    "fec_seqno_out_of_range",
    "fec_truncated_data_size",
    "fec_too_many_symbols",
    "fec_data_size_over_limit",
    "fec_negative_data_size",
    "lz4_declared_over_limit",
    "lz4_declared_negative",
    "lz4_bomb",
    "lz4_bomb_at_limit",
    "lz4_size_mismatch",
    "lz4_truncated",
    "lz4_not_boc",
    "compressed_over_limit",
    "boc_v2_declared_over_limit",
    "boc_v2_bomb",
    "boc_v2_unknown_algorithm",
    "uncompressed",
]


def interleave(controls, faults, per_window):
    """Each leader window opens with a control and carries faults after it."""
    sequence, queue, index = [], list(faults), 0
    while queue:
        sequence.append(controls[index % len(controls)])
        index += 1
        sequence.extend(queue[: per_window - 1])
        del queue[: per_window - 1]
    return sequence


WIRE_FAULT_PLAN = {
    "case": "wire_faults",
    "adversary_member": 3,
    "slow_member": 2,
    "wire_faults": interleave(CONTROLS, WIRE_FAULTS, 4),
    "wire_fault_seconds": 300,
    "memory_growth_limit_mib": 96,
    "recovery_seconds": 180,
    "phase_budget_seconds": 900,
}

FEC_LINE = "Failed to process broadcast"
CANDIDATE_LINE = "MISBEHAVIOR: Failed to deserialize block candidate broadcast"
RUST_REFUSED = "Refused two-step datagram FEC broadcast"
RUST_DECODE = "Error when processing two-step datagram FEC broadcast"
RUST_CANDIDATE = "failed to extract block info from candidate"

# How each implementation refuses each defect. A native FEC refusal is an
# overlay `Failed to process broadcast` warning, a native payload refusal a
# `MISBEHAVIOR` warning; None is a refusal the native node does not log (its
# source check answers `notready`). Several texts mean any one of them.
EXPECTED = {
    "fec_corrupt_symbols": {
        "native": ["broadcast data hash mismatch"],
        "rust": "data hash",
    },
    "fec_part_not_smaller_than_data": {
        "native": ["too big part size"],
        "rust": "too big part size",
    },
    "fec_empty_part": {
        "native": ["invalid FEC parameters"],
        "rust": "invalid FEC parameters",
    },
    "fec_seqno_out_of_range": {
        "native": ["too big seqno"],
        "rust": "too big seqno",
    },
    "fec_truncated_data_size": {
        "native": ["broadcast data hash mismatch"],
        "rust": "data hash",
    },
    "fec_too_many_symbols": {
        "native": ["invalid FEC parameters"],
        "rust": "invalid FEC parameters",
    },
    "fec_data_size_over_limit": {"native": None, "rust": "broadcast is forbidden"},
    "fec_negative_data_size": {"native": None, "rust": "broadcast is forbidden"},
    "lz4_declared_over_limit": {
        "native": ["invalid decompressed candidate size"],
        "rust": "invalid decompressed candidate size",
    },
    "lz4_declared_negative": {
        "native": ["invalid decompressed candidate size"],
        "rust": "invalid decompressed candidate size",
    },
    "lz4_bomb": {
        "native": ["lz4 decompression failed"],
        "rust": "LZ4 block expands beyond",
    },
    "lz4_bomb_at_limit": {
        "native": ["lz4 decompression failed"],
        "rust": "LZ4 block expands beyond",
    },
    "lz4_size_mismatch": {
        "native": ["decompressed size mismatch"],
        "rust": "ecompressed size mismatch",
    },
    "lz4_truncated": {
        "native": ["lz4 decompression failed", "decompressed size mismatch"],
        "rust": "LZ4",
    },
    "lz4_not_boc": {"native": [""], "rust": "BOC"},
    "compressed_over_limit": {
        "native": ["compressed candidate data is too big"],
        "rust": "compressed candidate data is too big",
    },
    "boc_v2_declared_over_limit": {
        "native": ["BOC decompression failed: invalid decompressed size"],
        "rust": "BOC decompression failed: invalid decompressed size",
    },
    "boc_v2_bomb": {
        "native": ["lz4 decompression failed"],
        "rust": "LZ4 block expands beyond",
    },
    "boc_v2_unknown_algorithm": {
        "native": ["Unknown compression algorithm"],
        "rust": "compression algorithm",
    },
    "uncompressed": {
        "native": ["Received decompressed tl object, while compression_enabled=true"],
        "rust": "Received decompressed tl object, while compression_enabled=true",
    },
}

FEC_SENT = re.compile(
    r"ADVERSARY_TEST: sequence=(\d+) slot=(\d+) fault=(\w+) sent FEC fault (\S+) "
    r"overlay=\S+ broadcast_id=([0-9a-f]{64}) data_hash=([0-9a-f]{64}) "
    r"payload_size=(\d+) declared_data_size=(-?\d+) part_size=(\d+) seqnos=\[([\d, ]*)\]"
)
FEC_NOT_SENT = re.compile(
    r"ADVERSARY_TEST: sequence=(\d+) slot=(\d+) fault=(\w+) FEC fault"
)
BOMB_FACTOR = 64
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def wire_fault_plan(plan):
    """The declared wire-fault case, exactly."""
    if plan != WIRE_FAULT_PLAN:
        raise ValueError("The wire-fault matrix differs from the declared case")
    if sorted(set(plan["wire_faults"]) - set(CONTROLS)) != sorted(WIRE_FAULTS):
        raise ValueError("The wire-fault sequence must carry every fault once")
    if set(EXPECTED) != set(WIRE_FAULTS):
        raise ValueError("Every wire fault needs a declared refusal")
    return plan


def carrier(fault):
    return "fec" if fault.startswith("fec_") else "candidate"


def b64(hex_value):
    return base64.b64encode(bytes.fromhex(hex_value)).decode()


def segment(path, start, end):
    with Path(path).open("rb") as handle:
        handle.seek(start)
        return ANSI.sub("", handle.read(max(0, end - start)).decode(errors="replace"))


def memory(pid):
    """Peak and current resident memory of one process, in KiB."""
    fields = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("VmHWM", "VmRSS"):
            fields[key] = int(value.split()[0])
    return fields


def sent_fec(adversary_text, sequence):
    """The crafted FEC broadcasts the adversary logged for one command."""
    failed = [
        m.groups()
        for m in FEC_NOT_SENT.finditer(adversary_text)
        if int(m.group(1)) == sequence
    ]
    if failed:
        raise RuntimeError(f"Crafted FEC broadcasts were not sent: {failed}")
    sent = {}
    for match in FEC_SENT.finditer(adversary_text):
        if int(match.group(1)) != sequence:
            continue
        slot = int(match.group(2))
        sent[slot] = {
            "fault": match.group(4),
            "broadcast_id": match.group(5),
            "data_hash": match.group(6),
            "payload_size": int(match.group(7)),
            "declared_data_size": int(match.group(8)),
            "part_size": int(match.group(9)),
            "seqnos": [
                int(s) for s in match.group(10).replace(" ", "").split(",") if s
            ],
        }
    return sent


def matching_shortfall(expected, lines):
    """Faults that cannot each own a distinct refusal line naming one of their
    reasons (Hall's condition over the faults' reason sets), or []."""
    faults = sorted(expected)
    for mask in range(1, 1 << len(faults)):
        chosen = [f for i, f in enumerate(faults) if mask >> i & 1]
        reasons = {reason for f in chosen for reason in expected[f]}
        if sum(any(r in line for r in reasons) for line in lines) < len(chosen):
            return chosen
    return []


def refusal_lines(text, prefix, reasons):
    return [
        line.strip()
        for line in text.splitlines()
        if prefix in line and any(reason in line for reason in reasons)
    ]


def judge_wire_faults(
    phase,
    plan,
    native_segments,
    native_texts,
    rust_segment,
    adversary_segment,
    native_certificates,
    rust_votes,
    native_lines,
):
    """Each defect refused by each native node and the honest Rust member with
    its own reason, never certified; each control received and notarized;
    peak memory bounded."""
    receipt = phase["receipt"]
    sent = receipt["sent"]
    if [entry["fault"] for entry in sent] != plan["wire_faults"]:
        raise RuntimeError(
            "The adversary sent another wire-fault sequence than declared"
        )
    cc, session_hex = receipt["catchain_seqno"], receipt["session_id"]
    fec = sent_fec(adversary_segment, receipt["sequence"])
    verdict = {"catchain_seqno": cc, "faults": [], "native": {}, "rust": {}}
    faults = [e for e in sent if not e["control"]]
    controls = [e for e in sent if e["control"]]
    for entry in sent:
        if entry["carrier"] != carrier(entry["fault"]):
            raise RuntimeError(f"{entry['fault']} went over another carrier")
        if entry["carrier"] == "fec" and entry["slot"] not in fec:
            raise RuntimeError(
                f"No crafted FEC broadcast was logged for {entry['fault']}"
            )

    # Native nodes: one logged refusal per defect, by reason; no defective slot
    # certified; every control received and notarized.
    for name, text in native_segments.items():
        node = {"refusals": {}, "controls": {}}
        for prefix, kind in ((FEC_LINE, "fec"), (CANDIDATE_LINE, "candidate")):
            expected = {
                e["fault"]: EXPECTED[e["fault"]]["native"]
                for e in faults
                if e["carrier"] == kind and EXPECTED[e["fault"]]["native"] is not None
            }
            lines = [line.strip() for line in text.splitlines() if prefix in line]
            shortfall = matching_shortfall(expected, lines)
            if shortfall:
                raise RuntimeError(f"{name} lacks one refusal each for {shortfall}")
            for fault, reasons in expected.items():
                node["refusals"][fault] = [
                    line for line in lines if any(reason in line for reason in reasons)
                ]
        rows = [
            r
            for r in native_certificates(native_texts[name])
            if r["catchain_seqno"] == cc
        ]
        for entry in faults:
            slot_rows = [r for r in rows if r["slot"] == entry["slot"]]
            if any(r["kind"] != "skip" for r in slot_rows):
                raise RuntimeError(
                    f"{name} certified a candidate in slot {entry['slot']}"
                )
            if not slot_rows:
                raise RuntimeError(f"{name} did not skip-certify slot {entry['slot']}")
        for entry in controls:
            honest = entry["honest_candidate_hash"]
            identity = f"candidate=Candidate{{id={{{entry['slot']}, {b64(honest)}, "
            received = [
                r["line"]
                for r in native_lines(native_texts[name], "CandidateReceived@", cc)
                if identity in r["line"]
            ]
            if not received:
                raise RuntimeError(f"{name} never received control {entry['fault']}")
            notarized = [
                r
                for r in rows
                if r["slot"] == entry["slot"]
                and r["kind"] == "notarize"
                and r["candidate_hash"] == honest
            ]
            if not notarized:
                raise RuntimeError(f"{name} did not notarize control {entry['fault']}")
            node["controls"][entry["fault"]] = {
                "slot": entry["slot"],
                "received": received[0],
                "notarize_signers": notarized[0]["signers"],
            }
        node["fec_refusal_lines"] = sum(FEC_LINE in line for line in text.splitlines())
        node["candidate_refusal_lines"] = sum(
            CANDIDATE_LINE in line for line in text.splitlines()
        )
        verdict["native"][name] = node

    # The honest Rust member: the same checks refuse the same input.
    rust = {"refusals": {}, "controls": {}}
    for entry in faults:
        reason = EXPECTED[entry["fault"]]["rust"]
        if entry["carrier"] == "fec":
            crafted = fec[entry["slot"]]
            if reason == "data hash":
                needle = f"Expected two-step datagram FEC broadcast {b64(crafted['data_hash'])} data hash"
                lines = [
                    l.strip()
                    for l in rust_segment.splitlines()
                    if RUST_DECODE in l and needle in l
                ]
            else:
                needle = f"{RUST_REFUSED} {b64(crafted['broadcast_id'])} "
                lines = [
                    l.strip()
                    for l in rust_segment.splitlines()
                    if needle in l and reason in l
                ]
            if not lines:
                raise RuntimeError(
                    f"The honest Rust member did not refuse {entry['fault']}"
                )
            rust["refusals"][entry["fault"]] = lines[0]
    expected = {
        e["fault"]: [EXPECTED[e["fault"]]["rust"]]
        for e in faults
        if e["carrier"] == "candidate"
    }
    lines = [
        line.strip() for line in rust_segment.splitlines() if RUST_CANDIDATE in line
    ]
    shortfall = matching_shortfall(expected, lines)
    if shortfall:
        raise RuntimeError(
            f"The honest Rust member lacks one refusal each for {shortfall}"
        )
    for fault, reasons in expected.items():
        rust["refusals"][fault] = [line for line in lines if reasons[0] in line]
    votes = [v for v in rust_votes(rust_segment) if v["session_hex"] == session_hex]
    for entry in faults:
        kinds = {v["kind"] for v in votes if v["slot"] == entry["slot"]}
        if kinds & {"notarize", "finalize"}:
            raise RuntimeError(f"The honest Rust member voted for slot {entry['slot']}")
    for entry in controls:
        kinds = {v["kind"] for v in votes if v["slot"] == entry["slot"]}
        if "notarize" not in kinds:
            raise RuntimeError(
                f"The honest Rust member did not notarize {entry['fault']}"
            )
        rust["controls"][entry["fault"]] = sorted(kinds)
    verdict["rust"] = rust

    # Peak memory: the bombs would show twice over.
    limit = max(e.get("decompression_limit", 0) for e in sent)
    bound = plan["memory_growth_limit_mib"] * 1024
    if BOMB_FACTOR * limit < 2 * bound * 1024:
        raise RuntimeError("The bombs are too small to show in peak memory")
    growth = {}
    for member, before in phase["memory_before"].items():
        after = phase["memory_after"].get(member)
        if after is None:
            continue
        growth[member] = after["VmHWM"] - before["VmHWM"]
        if growth[member] > bound:
            raise RuntimeError(
                f"Member {member} peak memory grew {growth[member]} KiB (bound {bound} KiB)"
            )
    verdict["memory"] = {
        "decompression_limit": limit,
        "bomb_bytes": BOMB_FACTOR * limit,
        "growth_bound_kib": bound,
        "peak_growth_kib": growth,
    }
    verdict["faults"] = [
        {
            "fault": e["fault"],
            "slot": e["slot"],
            "carrier": e["carrier"],
            "native": EXPECTED.get(e["fault"], {}).get("native"),
            "rust": EXPECTED.get(e["fault"], {}).get("rust"),
            "crafted": fec.get(e["slot"]) if e["carrier"] == "fec" else None,
        }
        for e in sent
    ]
    return verdict


async def exercise_wire_faults(m, plan):
    """Run the wire-fault command and collect what the judge needs. `m` holds
    the matrix helpers of `exercise_adversary_matrix`."""
    adversary = plan["adversary_member"]
    everyone = list(range(m.count))
    phase = {"log_offsets_before": m.log_sizes()}
    phase["memory_before"] = {i: memory(item["pid"]) for i, item in m.processes.items()}
    result, floor = await m.issue(
        adversary,
        {"wire_faults": {"faults": plan["wire_faults"]}},
        plan["wire_fault_seconds"],
        m.floor,
    )
    phase["receipt"] = result
    m.receipt["wire_faults"] = phase
    m.save()
    phase["rotation_after"], floor = await m.rotation(
        everyone,
        floor,
        "wire-faults-back",
        result["completed_at_unix_ms"] / 1000,
        everyone,
    )
    m.audit()
    phase["memory_after"] = {i: memory(item["pid"]) for i, item in m.processes.items()}
    phase["log_offsets_after"] = m.log_sizes()
    m.save()
    return phase, floor
