"""Two one-send local deployments, proven together at the receiving MC block."""

import asyncio
import base64
import copy
import hashlib
import json
import re
import time

from mixed_matrix import (
    NativeStateNotReady,
    child_checked,
    cpp_block,
    cpp_certificate,
    identity,
    native_state,
    write,
)
from workchain_deployment_fixture import (
    WorkchainDeployment,
    check_deployment_result,
    require_deployment_membership,
)


async def read_account_state(client, address, deadline):
    # Reads may precede local WC state availability after the one-shot send.
    # Retry only the SDK's explicit readiness error, never the broadcast.
    async with asyncio.timeout_at(deadline):
        while True:
            try:
                return await client.raw_get_account_state(address)
            except Exception as error:
                if getattr(error, "code", None) != 500 or not str(error).startswith(
                    "LITE_SERVER_NOTREADY:"
                ):
                    raise
            await asyncio.sleep(0.2)


async def wallet_seqno(client, address, deadline):
    from pytosiq_core import Cell

    state = await read_account_state(client, address, deadline)
    return Cell.one_from_boc(state.data).begin_parse().load_uint(32)


def require_roundtrip_membership(checked, receipts, names):
    require_deployment_membership(checked, receipts["source"], names)
    if identity(checked["block"]) != identity(receipts["destination"]["block"]):
        raise RuntimeError("Roundtrip proof names another receiving MC block")
    expected = dict(
        receipts["destination"]["required_transaction"], block_membership_checked=True
    )
    if checked.get("transaction") != expected:
        raise RuntimeError("Roundtrip MC transaction lacks exact membership")
    if (
        checked.get("status") != "block_and_state_match"
        or checked.get("mode") != "finality-witness"
        or checked.get("rpc_heads_checked") is not False
        or checked.get("state_update_matches_full_state") is not True
        or "state_update_matches_both" in checked
        or any(
            checked.get(k) is not True
            for k in (
                "file_hash_checked",
                "cell_hash_checked",
                "header_identity_checked",
            )
        )
    ):
        raise RuntimeError("Roundtrip requires an authenticated historical MC witness")
    states = checked.get("masterchain_states_check", {})
    if (
        states.get("mode") != "state-copies"
        or states.get("all_declared_states_match_block_update") is not True
        or states.get("finality_checked") is not False
        or states.get("fixture_validator_count") != len(names)
        or len(states.get("sources", [])) != len(names)
        or set(states.get("sources", [])) != set(names)
        or identity(states["block"]) != identity(receipts["destination"]["block"])
        or states.get("state_root_hash") != checked.get("state_root_hash")
    ):
        raise RuntimeError("Roundtrip lacks every MC endpoint's exact full state")
    link = checked.get("transaction_link", {})
    if (
        link.get("same_message_checked") is not True
        or link.get("amount_nanotos") != 100_000_000
        or link.get("source_transaction") != receipts["source"]["required_transaction"]
        or link.get("destination_transaction")
        != receipts["destination"]["required_transaction"]
        or len(base64.b64decode(link.get("message_hash", ""), validate=True)) != 32
    ):
        raise RuntimeError("Roundtrip transactions lack the same internal payment")


def check_roundtrip_result(value, cpp_count):
    if (
        not isinstance(value, dict)
        or value.get("status") != "funded_roundtrip_in_authenticated_blocks"
        or value.get("funding_amount_nanotos") != 1_000_000_000
        or value.get("return_amount_nanotos") != 100_000_000
    ):
        raise ValueError("Matrix lacks a confirmed funded roundtrip")
    receipts = value["receipts"]
    check_deployment_result(value.get("funding_proof"), cpp_count)
    if value["funding_proof"]["receipt"] != receipts["funding"]:
        raise ValueError("Roundtrip funding proof differs from its receipt")
    if (
        receipts["funding"]["address"] != receipts["source"]["address"]
        or receipts["source"]["required_transaction"]["lt"]
        <= receipts["funding"]["required_transaction"]["lt"]
        or int(receipts["source"]["block"]["workchain"]) != 0
        or int(receipts["destination"]["block"]["workchain"]) != -1
    ):
        raise ValueError("Roundtrip source does not follow its funded deployment")
    names = [f"cpp-{i}" if i < cpp_count else f"rust-{i}" for i in range(4)]
    require_roundtrip_membership(value["checked"], receipts, names)
    logs = value["rust_execution"]
    if set(logs) != {str(i) for i in range(cpp_count, 4)} or any(
        set(record) != {"mc", "wc"}
        or any(
            item.get("kind")
            not in ("exact_candidate_validation", "authenticated_creator_collation")
            or not item.get("line")
            for item in record.values()
        )
        for record in logs.values()
    ):
        raise ValueError("Roundtrip lacks every Rust member's MC and WC execution")


class RoundtripDeployment:
    result_key = "workchain_roundtrip"

    def __init__(self, args, root, network, node, configs, names, rust_nodes):
        self.args, self.network, self.node = args, network, node
        self.configs, self.names, self.rust_nodes = configs, names, rust_nodes
        self.root = root / "workchain-roundtrip"
        self.root.mkdir()
        self.funding = WorkchainDeployment(
            args, root, network, node, configs, names, rust_nodes
        )
        self.funding_ready = asyncio.Event()
        self.receipts = self.evidence = self.verified = None
        self.last_checkpoint = None
        self.handles = None
        self.attempts = 0
        self.next_attempt = 0.0

    async def receipt(self, client, address, state, workchain):
        tx = state.last_transaction_id
        block = await client.lookup_block(workchain, -(1 << 63), lt=tx.lt)
        return {
            "address": address.to_str(False),
            "balance": state.balance,
            "block": json.loads(block.to_json()),
            "observed_masterchain": json.loads(state.block_id.to_json()),
            "required_transaction": {
                "account": base64.b64encode(address.hash_part).decode(),
                "lt": tx.lt,
                "hash": base64.b64encode(tx.hash).decode(),
            },
        }

    async def deploy(self, deadline):
        from contract import WalletState, WalletV1Blueprint, tos
        from nacl.signing import SigningKey
        from pytosiq_core import Cell

        def matches(state, blueprint, data=None):
            return (
                Cell.one_from_boc(state.code).hash == blueprint.state_init.code.hash
                and Cell.one_from_boc(state.data).hash
                == (data if data is not None else blueprint.state_init.data).hash
            )

        async with asyncio.timeout_at(deadline):
            await self.network.wait_mc_block(1)
            # The frozen Genesis already installs WC0. The sender is on MC;
            # a produced WC1 is not a prerequisite for submitting its transfer.
            # Actual WC execution/state/Final proofs still gate the return send.
            write(
                self.root / "source-ready.json",
                {
                    "source_workchain": -1,
                    "remaining_seconds": deadline - time.monotonic(),
                },
            )
            client = await self.node.toslib_client()
            wallet = self.network.zerostate.main_wallet(client)
            balance = (
                await read_account_state(client, wallet.address, deadline)
            ).balance
            if balance <= 2_000_000_000:
                raise RuntimeError("Roundtrip genesis wallet lacks amount and reserve")
            blueprint = WalletV1Blueprint(
                workchain=0,
                private_key=SigningKey(
                    hashlib.sha256(b"rtos-roundtrip-wc-v1").digest()
                ),
            )
            write(
                self.root / "funding-intent.json",
                {
                    "source": wallet.address.to_str(False),
                    "destination": blueprint.address.to_str(False),
                    "amount_nanotos": 1_000_000_000,
                    "broadcast_count": 1,
                    "source_balance": balance,
                },
            )
            source = await wallet.deploy(blueprint, tos(1))
            while True:
                state = await read_account_state(client, source.address, deadline)
                if (
                    state.balance > 0
                    and state.last_transaction_id is not None
                    and state.last_transaction_id.lt > 0
                ):
                    if not matches(state, blueprint):
                        raise RuntimeError("Roundtrip funded WC contract differs")
                    funding = await self.receipt(client, source.address, state, 0)
                    write(self.root / "funding-receipt.json", funding)
                    break
                await asyncio.sleep(0.2)
            self.funding.receipt = funding
            await self.funding_ready.wait()

            if state.balance <= 200_000_000:
                raise RuntimeError(
                    "Roundtrip WC wallet lacks return amount and reserve"
                )
            target_blueprint = WalletV1Blueprint(
                workchain=-1,
                private_key=SigningKey(
                    hashlib.sha256(b"rtos-roundtrip-mc-v1").digest()
                ),
            )
            write(
                self.root / "return-intent.json",
                {
                    "source": source.address.to_str(False),
                    "destination": target_blueprint.address.to_str(False),
                    "amount_nanotos": 100_000_000,
                    "broadcast_count": 1,
                    "source_balance": state.balance,
                },
            )
            target = await source.deploy(target_blueprint, tos("0.1"))
            while True:
                dst = await read_account_state(client, target.address, deadline)
                src = await read_account_state(client, source.address, deadline)
                if (
                    dst.balance > 0
                    and dst.last_transaction_id is not None
                    and dst.last_transaction_id.lt > 0
                    and src.last_transaction_id is not None
                    and src.last_transaction_id.lt
                    > funding["required_transaction"]["lt"]
                ):
                    expected = WalletState(
                        1, blueprint.private_key.verify_key
                    ).serialize()
                    if not matches(dst, target_blueprint) or not matches(
                        src, blueprint, expected
                    ):
                        raise RuntimeError(
                            "Roundtrip contract state or source sequence differs"
                        )
                    receipts = {
                        "funding": funding,
                        "source": await self.receipt(client, source.address, src, 0),
                        "destination": await self.receipt(
                            client, target.address, dst, -1
                        ),
                    }
                    write(self.root / "receipts.json", receipts)
                    # The roundtrip proof waits for the follow-up traffic, so
                    # the run does not leave its creator phase while sends
                    # are still in flight.
                    await self.traffic(
                        client,
                        [
                            ("mc-to-wc", wallet, blueprint, tos("0.01")),
                            ("wc-to-mc", source, target_blueprint, tos("0.001")),
                        ],
                        deadline,
                    )
                    # A later phase reuses both wallets for follow-up traffic.
                    self.handles = {
                        "client": client,
                        "routes": [
                            ("mc-to-wc", wallet, blueprint, tos("0.01")),
                            ("wc-to-mc", source, target_blueprint, tos("0.001")),
                        ],
                        "wallet": wallet,
                        "tos": tos,
                    }
                    self.receipts = receipts
                    return
                await asyncio.sleep(0.2)

    async def traffic(self, client, routes, deadline, label="traffic"):
        """Repeat both cross-workchain transfers, one confirmed send at a time.

        Each send is one external message to a wallet that emits one internal
        message to the other workchain. Spreading the sends over many slots
        lets every leader, native and Rust, include externals and
        cross-workchain messages in its candidates.
        """
        rounds = getattr(self.args, "roundtrip_traffic", 0)
        if rounds <= 0:
            return
        sends = []
        started = time.time()
        async with asyncio.timeout_at(deadline):
            for index in range(rounds):
                for route, sender, blueprint, amount in routes:
                    seqno = await wallet_seqno(client, sender.address, deadline)
                    await sender.deploy(blueprint, amount, seqno)
                    while await wallet_seqno(client, sender.address, deadline) == seqno:
                        await asyncio.sleep(0.2)
                    sends.append(
                        {
                            "round": index,
                            "route": route,
                            "source": sender.address.to_str(False),
                            "destination": blueprint.address.to_str(False),
                            "seqno": seqno,
                        }
                    )
        write(
            self.root / f"{label}.json",
            {
                "rounds": rounds,
                "sends": sends,
                "started_at_unix": started,
                "finished_at_unix": time.time(),
            },
        )

    def execution_logs(self):
        checked, _directory = self.evidence
        targets = {
            "mc": (self.receipts["destination"]["block"], checked["created_by"]),
            "wc": (
                self.receipts["source"]["block"],
                checked["workchain_check"]["created_by"],
            ),
        }
        evidence = {}
        for node in self.rust_nodes:
            member = base64.b64encode(
                hashlib.sha256(f"n6-validator-id-{node['index']}".encode()).digest()
            ).decode()
            exact, collations = {}, {}
            needles, patterns = {}, {}
            for label, (block, creator) in targets.items():
                prefix = f"{int(block['workchain'])}:8000000000000000, {block['seqno']}"
                root = base64.b64decode(block["root_hash"]).hex()
                file = base64.b64decode(block["file_hash"]).hex()
                needles[label] = f"ASYNC VALIDATED ({prefix}, rh {root}, fh {file})"
                if creator == member:
                    patterns[label] = re.compile(
                        r"^\("
                        + re.escape(prefix)
                        + r"\): ValidatorGroup::on_generate_slot: .*Collation successful$"
                    )
            total = 0
            with (node["directory"] / "node.log").open("rb") as log:
                while raw := log.readline((1 << 20) + 1):
                    total += len(raw)
                    if len(raw) > 1 << 20 or total > 256 << 20:
                        raise RuntimeError(
                            "Roundtrip execution log exceeds fixture bound"
                        )
                    text = raw.decode(errors="replace").rstrip("\r\n")
                    for label in targets:
                        if needles[label] in text:
                            exact[label] = {
                                "kind": "exact_candidate_validation",
                                "line": text,
                            }
                        elif label in patterns and patterns[label].fullmatch(text):
                            collations[label] = {
                                "kind": "authenticated_creator_collation",
                                "line": text,
                            }
                    if len(exact) == 2:
                        break
            record = {
                label: exact.get(label, collations.get(label)) for label in targets
            }
            if any(value is None for value in record.values()):
                return None
            evidence[str(node["index"])] = record
        return evidence

    async def observe(self, sample, checked, directory, deadline):
        self.last_checkpoint = (sample, checked, directory)
        await self.funding.observe(sample, checked, directory, deadline)
        if self.funding.verified is not None:
            self.funding_ready.set()
        if (
            self.receipts is None
            or self.funding.verified is None
            or self.verified is not None
        ):
            return
        async with asyncio.timeout_at(deadline):
            if self.evidence is None:
                await self.capture(sample, deadline)
            if self.evidence is not None:
                logs = self.execution_logs()
                if logs is not None:
                    result, proof_directory = self.evidence
                    self.verified = {
                        "status": "funded_roundtrip_in_authenticated_blocks",
                        "funding_amount_nanotos": 1_000_000_000,
                        "return_amount_nanotos": 100_000_000,
                        "receipts": self.receipts,
                        "funding_proof": self.funding.verified,
                        "checked": result,
                        "proof_directory": str(proof_directory),
                        "rust_execution": logs,
                    }
                    write(self.root / "result.json", self.verified)

    async def poll(self, deadline):
        if self.last_checkpoint is not None:
            await self.observe(*self.last_checkpoint, deadline)

    async def capture(self, sample, deadline):
        # The exact historical target has its own Final certificate and full
        # state checks. A previous checkpoint supplies only the proof context.
        target = self.receipts["destination"]["block"]
        if time.monotonic() < self.next_attempt:
            return
        if self.attempts >= 180:
            raise RuntimeError("Roundtrip state attempts exceed fixture bound")
        self.attempts += 1
        self.next_attempt = time.monotonic() + 1
        directory = self.root / ("check-" + str(self.attempts))
        directory.mkdir()
        source = self.receipts["source"]["block"]
        states = await asyncio.gather(
            *(
                native_state(
                    self.args.snapshot,
                    config,
                    name,
                    block,
                    directory / (label + "-" + name),
                )
                for label, block in [("mc", target), ("wc", source)]
                for config, name in zip(self.configs, self.names)
            ),
            return_exceptions=True,
        )
        for state in states:
            if isinstance(state, BaseException) and not isinstance(
                state, NativeStateNotReady
            ):
                raise state
        if any(isinstance(state, NativeStateNotReady) for state in states):
            return
        mc_states, wc_states = states[: len(self.names)], states[len(self.names) :]
        body_dir = directory / "mc-block"
        body_dir.mkdir()
        body = await cpp_block(self.args.snapshot, self.node, target, body_dir)
        cert_dir = directory / "certificate"
        cert_dir.mkdir()
        certificate = await cpp_certificate(
            self.args.snapshot, self.node, sample["zerostate"], target, cert_dir
        )
        request = {
            "mode": "finality-witness",
            "zerostate": sample["zerostate"],
            "governing_zerostate_boc": sample["governing_zerostate_boc"],
            "block": body,
            "masterchain_state": mc_states[0],
            "masterchain_states": mc_states,
            "references": sample["references"],
            "fixture_validator_count": 4,
            "required_transaction": self.receipts["destination"][
                "required_transaction"
            ],
            "certificates": [certificate],
            "body_transport": "native_cpp_liteserver",
        }
        if "governing_key_block" in sample:
            request["governing_key_block"] = copy.deepcopy(
                sample["governing_key_block"]
            )
        write(directory / "mc-request.json", request)
        await child_checked(
            [
                self.args.block_checker,
                directory / "mc-request.json",
                directory / "mc-checked.json",
            ],
            directory / "mc-checker.log",
        )
        mc = json.loads((directory / "mc-checked.json").read_text())
        tops = [
            b
            for b in mc["shard_tops"]
            if int(b["workchain"]) == 0 and int(b["shard"]) == -(1 << 63)
        ]
        if len(tops) != 1:
            raise RuntimeError("Roundtrip receiving MC lacks one full WC anchor")
        current = tops[0]
        client = await self.node.toslib_client()
        chain = []
        for index in range(65):
            if time.monotonic() >= deadline or int(current["seqno"]) < int(
                source["seqno"]
            ):
                raise RuntimeError(
                    "Roundtrip source is outside the MC-anchored WC ancestry"
                )
            child_dir = directory / ("wc-ancestor-" + str(index))
            child_dir.mkdir()
            body = await cpp_block(self.args.snapshot, self.node, current, child_dir)
            if identity(current) == identity(source):
                break
            if index == 64:
                raise RuntimeError("Roundtrip ancestry exceeds 64 links")
            typed = await client.lookup_block(
                0, -(1 << 63), seqno=int(current["seqno"])
            )
            if identity(json.loads(typed.to_json())) != identity(current):
                raise RuntimeError("Roundtrip ancestry lookup changed block identity")
            header = await client.get_block_header(typed)
            if len(header.prev_blocks) != 1:
                raise RuntimeError("Roundtrip requires unsplit WC ancestry")
            chain.append(body)
            current = json.loads(header.prev_blocks[0].to_json())
        request["workchain"] = {
            "block": body,
            "states": wc_states,
            "anchor_chain": chain,
            "required_transaction": self.receipts["source"]["required_transaction"],
        }
        request["required_roundtrip"] = {"amount_nanotos": 100_000_000}
        write(directory / "sample.json", request)
        await child_checked(
            [
                self.args.block_checker,
                directory / "sample.json",
                directory / "checked.json",
            ],
            directory / "checker.log",
        )
        result = json.loads((directory / "checked.json").read_text())
        require_roundtrip_membership(result, self.receipts, self.names)
        self.evidence = (result, directory)
