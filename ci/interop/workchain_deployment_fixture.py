"""One confirmed local deployment, bound to an authenticated all-endpoint WC sample."""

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
    identity,
    native_state,
    write,
)


def require_deployment_membership(checked, receipt, names):
    wc = checked.get("workchain_check", {})
    if identity(wc.get("block", {})) != identity(receipt["block"]):
        raise RuntimeError("Deployment evidence names another workchain block")
    tx = wc.get("transaction", {})
    if tx.get("block_membership_checked") is not True or any(
        tx.get(k) != receipt["required_transaction"][k]
        for k in ["account", "lt", "hash"]
    ):
        raise RuntimeError("Deployment transaction lacks exact block membership")
    if any(
        wc.get(k) is not True
        for k in [
            "masterchain_anchor_checked",
            "block_file_cell_and_header_checked",
            "all_declared_states_match_block_update",
        ]
    ):
        raise RuntimeError("Deployment lacks authenticated full workchain states")
    states = wc.get("states", [])
    if (
        len(states) != len(names)
        or {s["name"] for s in states} != set(names)
        or wc.get("fixture_validator_count") != len(names)
    ):
        raise RuntimeError("Deployment requires exactly every endpoint's state")
    certs = checked.get("verified_final_certificates", [])
    if not certs or any(c.get("final_certificate_checked") is not True for c in certs):
        raise RuntimeError("Deployment lacks authenticated Final evidence")


def check_deployment_result(value, cpp_count):
    if (
        not isinstance(value, dict)
        or value.get("status") != "funded_transaction_in_authenticated_workchain"
    ):
        raise ValueError("Matrix lacks a confirmed workchain deployment")
    if value.get("amount_nanotos") != 1_000_000_000:
        raise ValueError("Deployment amount differs")
    receipt = value["receipt"]
    transaction = value["checked_transaction"]
    if transaction.get("block_membership_checked") is not True or any(
        transaction.get(k) != receipt["required_transaction"][k]
        for k in ["account", "lt", "hash"]
    ):
        raise ValueError("Deployment transaction membership differs")
    if set(value["rust_execution"]) != {str(i) for i in range(cpp_count, 4)}:
        raise ValueError("Deployment lacks every Rust member's execution evidence")
    if any(
        entry.get("kind")
        not in ("exact_candidate_validation", "authenticated_creator_collation")
        or not entry.get("line")
        for entry in value["rust_execution"].values()
    ):
        raise ValueError("Deployment Rust execution evidence is incomplete")


class WorkchainDeployment:
    result_key = "workchain_deployment"

    def __init__(self, args, root, network, node, configs, names, rust_nodes):
        self.args, self.network, self.node = args, network, node
        self.configs, self.names, self.rust_nodes = configs, names, rust_nodes
        self.root = root / "workchain-deployment"
        self.root.mkdir()
        self.receipt = self.evidence = self.verified = None
        self.last_checkpoint = None
        self.next_attempt = 0.0
        self.attempts = 0

    async def deploy(self, deadline):
        # This is only enabled for fresh, isolated local-test Genesis wallets.
        # A broadcast is sent once; a timeout never silently re-sends it.
        from contract import WalletV1Blueprint, tos
        from nacl.signing import SigningKey
        from pytosiq_core import Cell

        async with asyncio.timeout_at(deadline):
            await self.network.wait_mc_block(1)
            await self.network.wait_block(0, -(1 << 63), 1)
            client = await self.node.toslib_client()
            wallet = self.network.zerostate.main_wallet(client)
            source = await client.raw_get_account_state(wallet.address)
            if source.balance <= 2_000_000_000:
                raise RuntimeError("Local deployment wallet lacks amount and reserve")
            blueprint = WalletV1Blueprint(
                workchain=0,
                private_key=SigningKey(
                    hashlib.sha256(b"rtos-wc-deployment-destination-v1").digest()
                ),
            )
            write(
                self.root / "intent.json",
                {
                    "amount_nanotos": 1_000_000_000,
                    "source": wallet.address.to_str(False),
                    "destination": blueprint.address.to_str(False),
                    "source_balance": source.balance,
                    "broadcast_count": 1,
                },
            )
            destination = await wallet.deploy(blueprint, tos(1))
            while True:
                state = await client.raw_get_account_state(destination.address)
                tx = state.last_transaction_id
                if state.balance > 0 and tx is not None and tx.lt > 0:
                    if (
                        Cell.one_from_boc(state.code).hash
                        != blueprint.state_init.code.hash
                        or Cell.one_from_boc(state.data).hash
                        != blueprint.state_init.data.hash
                    ):
                        raise RuntimeError(
                            "Funded account differs from the deployed contract"
                        )
                    block = await client.lookup_block(0, -(1 << 63), lt=tx.lt)
                    self.receipt = {
                        "address": destination.address.to_str(False),
                        "balance": state.balance,
                        "block": json.loads(block.to_json()),
                        "observed_masterchain": json.loads(state.block_id.to_json()),
                        "required_transaction": {
                            "account": base64.b64encode(
                                destination.address.hash_part
                            ).decode(),
                            "lt": tx.lt,
                            "hash": base64.b64encode(tx.hash).decode(),
                        },
                    }
                    write(self.root / "receipt.json", self.receipt)
                    return
                await asyncio.sleep(0.2)

    def execution_logs(self):
        checked, _directory = self.evidence
        wc = checked["workchain_check"]
        block = self.receipt["block"]
        root = base64.b64decode(block["root_hash"]).hex()
        file = base64.b64decode(block["file_hash"]).hex()
        needle = f"ASYNC VALIDATED (0:8000000000000000, {block['seqno']}, rh {root}, fh {file})"
        evidence = {}
        for node in self.rust_nodes:
            path = node["directory"] / "node.log"
            kind = "exact_candidate_validation"
            creator = base64.b64encode(
                hashlib.sha256(f"n6-validator-id-{node['index']}".encode()).digest()
            ).decode()
            collation = None
            pattern = re.compile(
                r"^\(0:8000000000000000, "
                + str(block["seqno"])
                + r"\): ValidatorGroup::on_generate_slot: .*Collation successful$"
            )
            line = None
            total = 0
            with path.open("rb") as log:
                while raw := log.readline((1 << 20) + 1):
                    total += len(raw)
                    if len(raw) > 1 << 20 or total > 256 << 20:
                        raise RuntimeError(
                            "Deployment execution log exceeds fixture bound"
                        )
                    text = raw.decode(errors="replace").rstrip("\r\n")
                    if needle in text:
                        line = text
                        break
                    if wc["created_by"] == creator and pattern.fullmatch(text):
                        collation = text
            if line is None and collation is not None:
                # The authenticated block binds the local producer. A creator
                # executes while collating and may reuse its cached result.
                line, kind = collation, "authenticated_creator_collation"
            if line is None:
                return None
            evidence[str(node["index"])] = {"kind": kind, "line": line}
        return evidence

    async def observe(self, sample, checked, directory, deadline):
        self.last_checkpoint = (sample, checked, directory)
        if self.receipt is None or self.verified is not None:
            return
        async with asyncio.timeout_at(deadline):
            if self.evidence is None:
                await self.capture(sample, checked, deadline)
            if self.evidence is not None:
                logs = self.execution_logs()
                if logs is not None:
                    checked, directory = self.evidence
                    self.verified = {
                        "status": "funded_transaction_in_authenticated_workchain",
                        "amount_nanotos": 1_000_000_000,
                        "receipt": self.receipt,
                        "sample_directory": str(directory),
                        "rust_execution": logs,
                        "checked_transaction": checked["workchain_check"][
                            "transaction"
                        ],
                    }
                    write(self.root / "result.json", self.verified)

    async def poll(self, deadline):
        if self.last_checkpoint is not None:
            await self.observe(*self.last_checkpoint, deadline)

    async def capture(self, sample, checked, deadline):
        cursor = checked.get("workchain_check")
        target = self.receipt["block"]
        # An authenticated MC state already supplies its WC top. Do not wait
        # for the separate general WC checkpoint/history collector to finish.
        if cursor is None:
            tops = [
                top
                for top in checked.get("shard_tops", [])
                if int(top["workchain"]) == 0 and int(top["shard"]) == -(1 << 63)
            ]
            if len(tops) > 1:
                raise RuntimeError("Deployment requires one full WC anchor")
            if not tops:
                return
            current = tops[0]
        else:
            current = cursor["block"]
        if int(current["seqno"]) < int(target["seqno"]):
            return
        if time.monotonic() < self.next_attempt:
            return
        if self.attempts >= 180:
            raise RuntimeError("Deployment state attempts exceed fixture bound")
        self.next_attempt = time.monotonic() + 1.0
        self.attempts += 1
        directory = self.root / ("check-" + str(self.attempts))
        directory.mkdir()
        client = await self.node.toslib_client()
        if cursor is None:
            top_dir = directory / "anchored-top"
            top_dir.mkdir()
            body = await cpp_block(self.args.snapshot, self.node, current, top_dir)
        else:
            body = sample["workchain"]["block"]
        chain = []
        for _ in range(64):
            if identity(current) == identity(target):
                break
            if time.monotonic() >= deadline or int(current["seqno"]) <= int(
                target["seqno"]
            ):
                raise RuntimeError("Deployment target is not in the anchored workchain")
            typed = await client.lookup_block(
                0, -(1 << 63), seqno=int(current["seqno"])
            )
            if identity(json.loads(typed.to_json())) != identity(current):
                raise RuntimeError("Native ancestry lookup changed block identity")
            header = await client.get_block_header(typed)
            if len(header.prev_blocks) != 1:
                raise RuntimeError(
                    "Deployment fixture requires unsplit workchain ancestry"
                )
            chain.append(body)
            current = json.loads(header.prev_blocks[0].to_json())
            target_dir = directory / ("ancestor-" + str(current["seqno"]))
            target_dir.mkdir()
            body = await cpp_block(self.args.snapshot, self.node, current, target_dir)
        else:
            raise RuntimeError("Deployment ancestry exceeds fixture bound")
        if identity(current) != identity(target):
            raise RuntimeError("Deployment ancestry did not reach the exact block")
        results = await asyncio.gather(
            *(
                native_state(self.args.snapshot, config, name, target, directory / name)
                for config, name in zip(self.configs, self.names)
            ),
            return_exceptions=True,
        )
        for result in results:
            if isinstance(result, BaseException) and not isinstance(
                result, NativeStateNotReady
            ):
                raise result
        if any(isinstance(result, NativeStateNotReady) for result in results):
            return
        request = copy.deepcopy(sample)
        request["workchain"] = {
            "block": body,
            "states": results,
            "anchor_chain": chain,
            "required_transaction": self.receipt["required_transaction"],
        }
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
        require_deployment_membership(result, self.receipt, self.names)
        self.evidence = (result, directory)
