"""Collect authenticated past MC creators without claiming past RPC heads."""

import asyncio
import base64
import copy
import hashlib
import json
import re
import time

from mixed_matrix import (
    child_checked,
    cpp_block,
    cpp_certificate,
    identity,
    native_state,
    write,
)


async def collect_masterchain_history(
    args,
    nodes,
    lite_configs,
    endpoint_names,
    sample,
    checked,
    directory,
    deadline,
    missing,
    expected_weights,
    cache,
):
    missing = set(missing)
    if not missing:
        return []
    if "previous_block" not in checked:
        raise RuntimeError(
            "Masterchain history requires an ancestry-capable native checker"
        )
    if len(endpoint_names) not in (3, 4, 6) or len(set(endpoint_names)) != len(
        endpoint_names
    ):
        raise RuntimeError("Historical MC requires every declared endpoint")
    expected_members = {
        base64.b64encode(
            hashlib.sha256(f"n6-validator-id-{i}".encode()).digest()
        ).decode(): weight
        for i, weight in expected_weights.items()
    }
    if len(expected_members) != len(endpoint_names) or len(lite_configs) != len(
        endpoint_names
    ):
        raise RuntimeError("Historical MC committee differs from endpoint set")

    def certificates_valid(full):
        certificates = full.get("verified_final_certificates")
        if not isinstance(certificates, list) or not certificates:
            return False
        quorum = (sum(expected_members.values()) * 2 + 2) // 3
        for cert in certificates:
            ids = cert.get("validator_ids", [])
            if (
                cert.get("final_certificate_checked") is not True
                or len(ids) != len(set(ids))
                or not set(ids) <= set(expected_members)
            ):
                return False
            weight = sum(expected_members[i] for i in ids)
            if weight < quorum or cert.get("verified_weight") != weight:
                return False
        return True

    def remaining():
        budget = deadline - time.monotonic()
        if budget <= 0:
            raise TimeoutError("Historical MC exceeded the original matrix deadline")
        return budget

    cursor = checked
    results = []
    for _ in range(64):
        remaining()
        parent = cursor["previous_block"]
        if int(parent["seqno"]) == 0:
            break
        if (
            int(parent["workchain"]) != -1
            or int(parent["shard"]) != -(1 << 63)
            or int(parent["seqno"]) + 1 != int(cursor["block"]["seqno"])
        ):
            raise RuntimeError("Historical MC parent is not the exact predecessor")
        key = (identity(sample["zerostate"]), identity(parent), tuple(endpoint_names))
        if key in cache:
            item = cache[key]
        else:
            target = directory / ("mc-history-" + str(parent["seqno"]))
            target.mkdir()
            body = await asyncio.wait_for(
                cpp_block(args.snapshot, nodes[0], parent, target), remaining()
            )
            states = await asyncio.wait_for(
                asyncio.gather(
                    *(
                        native_state(args.snapshot, config, name, parent, target / name)
                        for name, config in zip(endpoint_names, lite_configs)
                    )
                ),
                remaining(),
            )
            certificate = await asyncio.wait_for(
                cpp_certificate(
                    args.snapshot, nodes[0], sample["zerostate"], parent, target
                ),
                remaining(),
            )
            request = copy.deepcopy(
                {
                    k: sample[k]
                    for k in (
                        "zerostate",
                        "governing_zerostate_boc",
                        "governing_key_block",
                        "fixture_validator_count",
                    )
                    if k in sample
                }
            )
            request.update(
                mode="finality-witness",
                block=body,
                masterchain_state=states[0],
                certificates=[certificate],
            )
            write(target / "sample.json", request)
            await asyncio.wait_for(
                child_checked(
                    [
                        args.block_checker,
                        target / "sample.json",
                        target / "checked.json",
                    ],
                    target / "checker.log",
                ),
                remaining(),
            )
            copies = {"mode": "state-copies", "block": body, "states": states}
            write(target / "states.json", copies)
            await asyncio.wait_for(
                child_checked(
                    [
                        args.block_checker,
                        target / "states.json",
                        target / "states-checked.json",
                    ],
                    target / "states-checker.log",
                ),
                remaining(),
            )
            item = (
                json.loads((target / "checked.json").read_text()),
                target,
                json.loads((target / "states-checked.json").read_text()),
            )
        full, target, copies = item
        members = full["configuration"]["current"]["members"]
        if (
            identity(full["block"]) != identity(parent)
            or full.get("mode") != "finality-witness"
            or full.get("rpc_heads_checked") is not False
            or full.get("state_update_matches_full_state") is not True
            or not certificates_valid(full)
            or full["created_by"] not in expected_members
            or len(members) != len(expected_members)
            or {m["validator_id"]: m["weight"] for m in members} != expected_members
            or copies.get("mode") != "state-copies"
            or copies.get("finality_checked") is not False
            or identity(copies["block"]) != identity(parent)
            or copies["state_root_hash"] != full["state_root_hash"]
            or len(copies["sources"]) != len(endpoint_names)
            or set(copies["sources"]) != set(endpoint_names)
        ):
            raise RuntimeError(
                "Historical MC native evidence differs from the exact checkpoint"
            )
        cache[key] = item
        cursor = full
        if cursor["created_by"] in missing:
            results.append(item)
            missing.remove(cursor["created_by"])
            if not missing:
                break
    return results


def record_masterchain_history(item, descendant, expected, rust_nodes, creators, root):
    checked, directory, copies = item
    creator = checked["created_by"]
    if creator not in expected:
        raise RuntimeError("Historical MC has an unexpected creator")
    language, member = expected[creator]
    evidence = {
        "member": member,
        "language": language,
        "block_check": checked,
        "sample_directory": str(directory),
        "historical": True,
        "authenticated_descendant": descendant,
        "full_state_copies": copies,
    }
    if language == "rust":
        node = next(n for n in rust_nodes if n["index"] == member)
        height = int(checked["block"]["seqno"])
        match = re.search(
            r"^\(-1:8000000000000000, "
            + str(height)
            + r"\): ValidatorGroup::on_generate_slot: .*Collation successful$",
            (node["directory"] / "node.log").read_text(errors="replace"),
            re.MULTILINE,
        )
        if not match:
            raise RuntimeError(
                "Historical Rust MC creator lacks local collation evidence"
            )
        evidence["local_collation"] = match.group(0)
    creators.setdefault(creator, evidence)
    write(root / "creators.json", creators)
