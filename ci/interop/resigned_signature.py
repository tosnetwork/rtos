"""The same consensus event under fresh randomized signature bytes, judged.

ML-DSA signing is randomized: one member signing one vote twice produces two
different, equally valid signatures. The adversary member re-broadcasts its
own vote with fresh bytes and sends one valid certificate twice, the second
copy with every signature made again. These helpers judge, from the receipts
and the members' own logs, that no implementation counted the event twice or
reported an equivocation, and that every committed certificate keeps the
canonical form of one entry per signer, on the masterchain and the workchain.

Log slices are byte ranges recorded before and after the phase, so a judgment
reads only what the members logged while the resigned traffic was in flight.
"""

import base64
import hashlib
import re
import struct

ANSI = re.compile(r"\x1b\[[0-9;]*m")
NATIVE_CERTIFICATE = re.compile(
    r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\]\[pool\.cpp:\d+\]"
    r"\[!valgroup\((-?\d+),8000000000000000\)\.(\d+)\.SimplexPool\]\s+Obtained certificate for "
    r"(?:(NotarizeVote|FinalizeVote)\{id=\{(\d+), ([A-Za-z0-9+/=]+), [^}]*\}\}"
    r"|SkipVote\{slot=(\d+)\}): ([V.]+)\s*$",
    re.MULTILINE,
)
# Equivocation, a refused vote or a refused certificate, as each implementation logs it.
NATIVE_EQUIVOCATION = (
    "MISBEHAVIOR DETECTED",
    "We produced conflicting votes",
    "Dropping message from temporarily banned misbehaving",
)
NATIVE_VOTE_REFUSAL = "Dropping bad vote from"
NATIVE_CERTIFICATE_REFUSAL = "Dropping bad certificate from"
RUST_EQUIVOCATION = ("on_vote: MISBEHAVIOR", "MISBEHAVIOR: Dropping invalid vote")
RUST_VOTE_REFUSAL = "on_vote: FSM rejected vote"
RUST_CERTIFICATE_REFUSAL = "on_certificate: REJECTED"
SIGNATURE_SET = 0x590DA166
PQ_BLOCK_SIGNATURE = 0x535666D0
BOOL_TRUE = 0x997275B5
BOOL_FALSE = 0xBC799737


def window(path, start, end):
    """The bytes a log gained between two recorded sizes, as text."""
    with open(path, "rb") as stream:
        stream.seek(start)
        return stream.read(max(0, end - start)).decode(errors="replace")


def differing(a_hex, b_hex):
    a, b = bytes.fromhex(a_hex), bytes.fromhex(b_hex)
    return sum(x != y for x, y in zip(a, b)) + abs(len(a) - len(b))


def check_vote_receipt(receipt):
    """The re-broadcast vote is the same event with different valid bytes."""
    original, fresh = receipt["original_signature"], receipt["resigned_signature"]
    count = differing(original, fresh)
    if (
        receipt.get("action") != "resigned_vote"
        or not original
        or original == fresh
        or len(original) != len(fresh)
        or len(original) // 2 != receipt["signature_bytes"]
        or count != receipt["differing_signature_bytes"]
        or count == 0
        or receipt.get("both_signatures_verify") is not True
        or receipt["original_payload_sha256"] == receipt["resigned_payload_sha256"]
        or not re.fullmatch(r"[0-9a-f]{64}", receipt["unsigned_vote_sha256"])
    ):
        raise ValueError("A resigned vote receipt is not one event under fresh bytes")
    return {
        "vote": receipt["vote"],
        "slot": receipt["slot"],
        "signature_bytes": receipt["signature_bytes"],
        "differing_signature_bytes": count,
        "original_signature_sha256": hashlib.sha256(
            bytes.fromhex(original)
        ).hexdigest(),
        "resigned_signature_sha256": hashlib.sha256(bytes.fromhex(fresh)).hexdigest(),
    }


def check_certificate_receipt(receipt):
    """Both copies name the same signers in order; every signature differs."""
    first, second = receipt["first"]["entries"], receipt["second"]["entries"]
    if receipt.get("action") != "resigned_certificate" or not first:
        raise ValueError("A resigned certificate receipt is malformed")
    counts = []
    for a, b in zip(first, second, strict=True):
        if a["index"] != b["index"] or a["signature"] == b["signature"]:
            raise ValueError(
                "A resigned certificate copy differs beyond its signatures"
            )
        counts.append(differing(a["signature"], b["signature"]))
    indices = [entry["index"] for entry in first]
    if (
        len(set(indices)) != len(indices)
        or indices != receipt["signers"]
        or counts != receipt["differing_signature_bytes"]
        or receipt["first"]["payload_sha256"] == receipt["second"]["payload_sha256"]
    ):
        raise ValueError("A resigned certificate is not one canonical event twice")
    return {
        "vote": receipt["vote"],
        "slot": receipt["slot"],
        "signers": indices,
        "differing_signature_bytes": counts,
    }


def native_certificates(text):
    rows = []
    for match in NATIVE_CERTIFICATE.finditer(ANSI.sub("", text)):
        stamp, wc, cc, kind, slot, candidate, skip_slot, bitmap = match.groups()
        rows.append(
            {
                "time": stamp,
                "workchain": int(wc),
                "catchain_seqno": int(cc),
                "kind": {
                    "NotarizeVote": "notarize",
                    "FinalizeVote": "finalize",
                    None: "skip",
                }[kind],
                "slot": int(slot if kind else skip_slot),
                "candidate_hash": base64.b64decode(candidate).hex() if kind else None,
                "signers": [i for i, mark in enumerate(bitmap) if mark == "V"],
            }
        )
    return rows


def session_lines(text, needle, workchain, catchain_seqno):
    tag = f"[!valgroup({workchain},8000000000000000).{catchain_seqno}."
    return [
        line.strip()
        for line in ANSI.sub("", text).splitlines()
        if needle in line and tag in line
    ]


def anywhere(text, needles):
    return [
        line.strip()
        for line in ANSI.sub("", text).splitlines()
        if any(n in line for n in needles)
    ]


def judge_vote(receipt, native_windows, rust_windows):
    """No implementation reported equivocation, refused the vote or obtained a
    second certificate for the event while the resigned vote was in flight."""
    wc, cc = receipt["workchain"], receipt["catchain_seqno"]
    verdict = {
        "sequence": receipt["sequence"],
        "workchain": wc,
        "catchain_seqno": cc,
        **check_vote_receipt(receipt),
        "native": {},
        "rust": {},
    }
    for name, text in native_windows.items():
        equivocation = anywhere(text, NATIVE_EQUIVOCATION)
        refused = session_lines(text, NATIVE_VOTE_REFUSAL, wc, cc)
        same = [
            row
            for row in native_certificates(text)
            if (row["workchain"], row["catchain_seqno"], row["slot"], row["kind"])
            == (wc, cc, receipt["slot"], receipt["vote"])
        ]
        if equivocation or refused:
            raise RuntimeError(
                f"{name} reported the resigned vote: {equivocation or refused}"
            )
        if len({row["candidate_hash"] for row in same}) != len(same):
            raise RuntimeError(f"{name} obtained the resigned vote's certificate twice")
        verdict["native"][name] = {"certificates_for_event": same}
    for name, text in rust_windows.items():
        equivocation = anywhere(text, RUST_EQUIVOCATION)
        refused = [
            line
            for line in anywhere(text, (RUST_VOTE_REFUSAL,))
            if receipt["session_id"] in line
        ]
        if equivocation or refused:
            raise RuntimeError(
                f"{name} reported the resigned vote: {equivocation or refused}"
            )
        verdict["rust"][name] = {"equivocation": 0, "refusals": 0}
    return verdict


def judge_certificate(receipt, native_windows, rust_verdict_window):
    """Every native node obtained the certificate exactly once and refused no
    copy; the honest Rust member received it, stored it exactly once and
    refused nothing."""
    wc, cc, slot = receipt["workchain"], receipt["catchain_seqno"], receipt["slot"]
    verdict = {
        "sequence": receipt["sequence"],
        "workchain": wc,
        "catchain_seqno": cc,
        **check_certificate_receipt(receipt),
        "native": {},
    }
    for name, text in native_windows.items():
        refused = session_lines(text, NATIVE_CERTIFICATE_REFUSAL, wc, cc)
        obtained = [
            row
            for row in native_certificates(text)
            if (row["workchain"], row["catchain_seqno"], row["slot"], row["kind"])
            == (wc, cc, slot, receipt["vote"])
        ]
        equivocation = anywhere(text, NATIVE_EQUIVOCATION)
        if refused or equivocation or len(obtained) != 1:
            raise RuntimeError(
                f"{name}: {len(obtained)} obtained and {len(refused)} refused copies, "
                f"{equivocation}"
            )
        verdict["native"][name] = obtained[0]
    session = receipt["session_id"]
    lines = [line for line in rust_verdict_window.splitlines() if session in line]
    source = f"source_idx=Some(v{receipt['local_index']:03d}) kind={receipt['vote']} slot=s{slot} "
    received = [line for line in lines if source in line]
    stored_kind = {"skip": "SkipCert", "notarize": "NotarCert", "finalize": "FinalCert"}
    stored = [
        line
        for line in lines
        if f"stored {stored_kind[receipt['vote']]} slot=s{slot} " in line
    ]
    refused = [line for line in lines if RUST_CERTIFICATE_REFUSAL in line]
    if not received or len(stored) != 1 or refused:
        raise RuntimeError(
            f"Honest Rust member: {len(received)} received, {len(stored)} stored, "
            f"{len(refused)} refused"
        )
    verdict["rust"] = {"received_copies": len(received), "stored": stored[0].strip()}
    return verdict


def canonical_masterchain(entries):
    """Every authenticated masterchain final certificate names each signer once."""
    for entry in entries:
        if len(set(entry["signers"])) != len(entry["signers"]):
            raise RuntimeError(f"MC{entry['seqno']} final certificate repeats a signer")
    return {"certificates": len(entries)}


def _bytes(data, offset):
    length = data[offset]
    if length < 254:
        start, size = offset + 1, length
    else:
        start, size = (
            offset + 4,
            int.from_bytes(data[offset + 1 : offset + 4], "little"),
        )
    end = start + size
    padded = end + (-(end - offset) % 4)
    if padded > len(data):
        raise ValueError("Truncated TL bytes")
    return data[start:end], padded


def signature_set(carrier):
    """Decode a tonNode.signatureSet.simplexPq carrier into its entries."""
    data = base64.b64decode(carrier)
    if len(data) < 16 or struct.unpack_from("<I", data, 0)[0] != SIGNATURE_SET:
        raise ValueError("Not a post-quantum Simplex signature set")
    flag, cc, _set_hash, count = struct.unpack_from("<IiiI", data, 4)
    if flag not in (BOOL_TRUE, BOOL_FALSE) or not 0 < count <= 1000:
        raise ValueError("Malformed signature set header")
    offset, entries = 20, []
    for _ in range(count):
        if struct.unpack_from("<I", data, offset)[0] == PQ_BLOCK_SIGNATURE:
            offset += 4
        validator = data[offset : offset + 32].hex()
        (algorithm,) = struct.unpack_from("<i", data, offset + 32)
        signature, offset = _bytes(data, offset + 36)
        entries.append(
            {
                "validator_id": validator,
                "algorithm_id": algorithm,
                "signature_bytes": len(signature),
            }
        )
    session = data[offset : offset + 32].hex()
    (slot,) = struct.unpack_from("<i", data, offset + 32)
    if offset + 40 > len(data):
        raise ValueError("Signature set lacks its candidate")
    return {
        "final": flag == BOOL_TRUE,
        "cc_seqno": cc,
        "entries": entries,
        "session_id": session,
        "slot": slot,
    }


def canonical_workchain(captured, member_ids, resigned_votes):
    """Every captured workchain finality carrier names each signer once, only
    committee members sign, and a carrier for a resigned event holds the
    resigned signer at most once."""
    rows = []
    for row in captured:
        decoded = signature_set(row["signature_set"])
        ids = [entry["validator_id"] for entry in decoded["entries"]]
        if len(set(ids)) != len(ids):
            raise RuntimeError("A workchain finality carrier repeats a signer")
        unknown = set(ids) - set(member_ids)
        if unknown:
            raise RuntimeError("A workchain finality carrier names a non-member")
        if decoded["session_id"] != row["session"]:
            raise RuntimeError("A workchain carrier names another session")
        rows.append(
            {
                "block": row["block"]["id"],
                "is_final": row["is_final"],
                "carrier_final": decoded["final"],
                "slot": decoded["slot"],
                "session_id": decoded["session_id"],
                "signers": sorted(member_ids.index(i) for i in ids),
            }
        )
    events = []
    for receipt in resigned_votes:
        for row in rows:
            if (row["session_id"], row["slot"]) == (
                receipt["session_id"],
                receipt["slot"],
            ):
                events.append({"sequence": receipt["sequence"], "carrier": row})
    if not rows:
        raise RuntimeError("No workchain finality carrier was captured")
    return {"carriers": rows, "carriers_for_resigned_events": events}
