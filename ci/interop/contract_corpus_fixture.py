"""Deploy and drive the target contracts on a same-Genesis mixed run.

The local TOS network carries no pool, Agent Account, Task Escrow or wallet
other than its validators' simple wallets. This phase deploys every one of the
target codes on the mixed run's masterchain and drives its operations as
ordinary traffic, one confirmed send at a time:

- simple wallet (the Genesis wallet) and wallet v3 (the epoch-8 zero state
  and tos-ops #97 operator, owner and bootstrap wallets): external
  self-deployment, deployment by StateInit, every send mode, four messages in
  one external, action-phase failures, bounces from missing accounts,
  credit-only creation, carrying the whole balance and self-destruction;
- the single-nominator pool and its validator controller: deployment by the
  operator wallet, owner deposits and withdrawals (also by the "w" comment),
  new-stake and recover-stake forwarded to the elector and its refusals,
  controller rotation (CHANGE_VALIDATOR_ADDRESS) after which the old
  controller is ignored, raw sends, code upgrade and every owner/controller
  refusal;
- the Agent Account: deployment, controller native send, task send, deploy
  send, checked contract call (bounced by its target), sequence cancel,
  owner policy update, controller rotation and the refusals of the owner
  path, plus a post-acceptance failure that keeps its sequence advance;
- the Task Escrow: claim, accept, result, settle (with and without an
  attestor signature), cancel, reject, dispute and resolve, timeout of an
  open and of an accepted task, attestor rotation and revocation, and every
  refusal the internal path reaches.

Every send is recorded in `contract-corpus/steps.json`. When the traffic has
settled, the window of masterchain blocks that carries it is captured with
`ci/conformance/local_network_txn_capture.py` from a native liteserver, so
the offline replay can rebuild each transaction from the real blocks.

External messages refused before acceptance never reach a block; those paths
stay with the executor variant families.
"""

import asyncio
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

from mixed_matrix import write

SUBWALLET = 698983191
DAY = 86400

POOL_WITHDRAW = 0x1000
POOL_CHANGE_VALIDATOR = 0x1001
POOL_SEND_RAW = 0x7702
POOL_UPGRADE = 0x9903
POOL_NEW_STAKE = 0x4E73744B
POOL_RECOVER = 0x47657424

AGENT_UPDATE_POLICY = 0x41475001
AGENT_ROTATE_CONTROLLER = 0x41475002
AGENT_TASK_SEND = 0x41475003
AGENT_NATIVE_SEND = 0x41475004
AGENT_CANCEL_SEQNO = 0x41475005
AGENT_DEPLOY_SEND = 0x41475006
AGENT_CHECKED_CALL = 0x41475007
AGENT_DOMAIN = bytes.fromhex(
    "ede715a9852fbba2c3c234ed0d27329ae34d6263a82cfb6215da87c91683b471"
)

TASK_ACCEPT = 0x54415301
TASK_RESULT = 0x54415302
TASK_SETTLE = 0x54415303
TASK_CANCEL = 0x54415304
TASK_TIMEOUT = 0x54415305
TASK_REJECT = 0x54415306
TASK_CLAIM = 0x54415307
TASK_DISPUTE = 0x54415308
TASK_RESOLVE = 0x54415309
TASK_ROTATE_ATTESTOR = 0x5441530A
TASK_REVOKE_ATTESTOR = 0x5441530B
TASK_SETTLE_DOMAIN = 0x54534532

TOS = 1_000_000_000

ROOT = Path(__file__).resolve().parents[2]
CAPTURE = ROOT / "ci" / "conformance" / "local_network_txn_capture.py"
CODES = Path(__file__).with_name("contract-corpus-codes.json")
SIMPLE_WALLET = "babebe93ee699d0f43a5719e5cb5bb379151d7e8bccdca654838a83cabed01ca"


def key(label):
    from nacl.signing import SigningKey

    return SigningKey(hashlib.sha256(b"rtos-contract-corpus-v1:" + label.encode()).digest())


def digest(label):
    return hashlib.sha256(b"rtos-contract-corpus-hash:" + label.encode()).digest()


def contract_codes():
    """The deployed code of every target contract (contract-corpus-codes.json:
    the reference SDK's frozen constants at the run's C++ revision)."""
    import base64

    from pytosiq_core import Cell

    table = json.loads(CODES.read_text())["codes"]
    codes = {}
    for name, short in [
        ("wallet_v3", "wallet_v3"),
        ("single_nominator_pool", "pool"),
        ("agent_account", "agent"),
        ("task_escrow", "escrow"),
    ]:
        cell = Cell.one_from_boc(base64.b64decode(table[name]["boc_base64"]))
        if cell.hash.hex() != table[name]["code_hash"]:
            raise RuntimeError(f"{name}: code differs from its recorded hash")
        codes[short] = cell
    return codes


class Corpus:
    def __init__(self, root, client, main, global_id, deadline):
        self.root = root
        self.client = client
        self.main = main
        self.global_id = global_id
        self.deadline = deadline
        self.steps = []
        self.accounts = {}

    # ---- chain reads ---------------------------------------------------

    async def state(self, address):
        from roundtrip_fixture import read_account_state

        return await read_account_state(self.client, address, self.deadline)

    async def last_lt(self, address):
        state = await self.state(address)
        tx = state.last_transaction_id
        return 0 if tx is None else tx.lt

    async def wait_lt(self, address, previous, label):
        async with asyncio.timeout_at(self.deadline):
            while True:
                state = await self.state(address)
                tx = state.last_transaction_id
                lt = 0 if tx is None else tx.lt
                if lt > previous:
                    return lt
                # A deleted account reads as absent (balance -1, lt 0): its
                # last transaction was the one that destroyed it.
                if previous > 0 and lt == 0 and state.balance < 0:
                    return "deleted"
                await asyncio.sleep(0.2)

    async def now(self):
        info = await self.client.get_masterchain_info()
        header = await self.client.get_block_header(info.last)
        return int(header.gen_utime)

    # ---- message building ----------------------------------------------

    @staticmethod
    def internal(src, dest, value, bounce, body=None, init=None):
        from pytosiq_core import Cell, CurrencyCollection, InternalMsgInfo, MessageAny

        return MessageAny(
            info=InternalMsgInfo(
                ihr_disabled=True,
                bounce=bounce,
                bounced=False,
                src=src,
                dest=dest,
                value=CurrencyCollection(tomis=value),
                ihr_fee=0,
                fwd_fee=0,
                created_lt=0,
                created_at=0,
            ),
            init=init,
            body=body if body is not None else Cell.empty(),
        )

    def register(self, name, address, code):
        self.accounts[name] = {"address": address.to_str(False), "code": code}

    def record(self, step):
        step["index"] = len(self.steps)
        step["recorded_at_unix"] = time.time()
        self.steps.append(step)
        write(self.root / "steps.json", {"steps": self.steps, "accounts": self.accounts})

    async def main_send(self, name, contract, dest, value, bounce, body=None, init=None,
                        mode=3, expect="accepted", watch=None):
        from pytosiq_core import WalletMessage
        from roundtrip_fixture import wallet_seqno

        target = dest if watch is None else watch
        before = await self.last_lt(target) if target is not None else 0
        seqno = await wallet_seqno(self.client, self.main.address, self.deadline)
        message = self.internal(self.main.address, dest, value, bounce, body, init)
        await self.main.send(WalletMessage(send_mode=mode, message=message), seqno)
        async with asyncio.timeout_at(self.deadline):
            while await wallet_seqno(self.client, self.main.address, self.deadline) == seqno:
                await asyncio.sleep(0.2)
        after = None
        if target is not None:
            try:
                async with asyncio.timeout(90):
                    after = await self.wait_lt(target, before, name)
            except TimeoutError:
                raise RuntimeError(
                    f"corpus step {name!r}: {target.to_str(False)} never received it"
                ) from None
        self.record(
            {
                "name": name,
                "contract": contract,
                "sender": "genesis simple wallet",
                "mode": mode,
                "destination": dest.to_str(False),
                "value_nanotos": value,
                "bounce": bounce,
                "expect": expect,
                "wallet_seqno": seqno,
                "target_lt": [before, after],
            }
        )

    async def external(self, name, contract, address, body, init=None, expect="accepted",
                       watch=()):
        """Send one external message and wait for the account to execute it."""
        from pytosiq_core import ExternalMsgInfo, MessageAny

        before = await self.last_lt(address)
        watched = {w.to_str(False): await self.last_lt(w) for w in watch}
        await self.client.send_external(
            MessageAny(info=ExternalMsgInfo(None, address, 0), init=init, body=body)
        )
        try:
            async with asyncio.timeout(90):
                after = await self.wait_lt(address, before, name)
        except TimeoutError:
            raise RuntimeError(f"corpus step {name!r}: the external never executed") from None
        delivered = {}
        for target in watch:
            try:
                async with asyncio.timeout(90):
                    delivered[target.to_str(False)] = await self.wait_lt(
                        target, watched[target.to_str(False)], name
                    )
            except TimeoutError:
                raise RuntimeError(
                    f"corpus step {name!r}: {target.to_str(False)} never received it"
                ) from None
        self.record(
            {
                "name": name,
                "contract": contract,
                "sender": "external",
                "destination": address.to_str(False),
                "expect": expect,
                "with_state_init": init is not None,
                "account_lt": [before, after],
                "delivered": delivered,
            }
        )


class WalletV3:
    """wallet3-code.fc: signature, global id, subwallet, valid_until, seqno,
    then any number of (mode, message) references."""

    def __init__(self, corpus, code, label, workchain=-1):
        from pytosiq_core import Address, Builder, StateInit

        self.corpus, self.label = corpus, label
        self.key = key(label)
        data = (
            Builder()
            .store_uint(0, 32)
            .store_uint(SUBWALLET, 32)
            .store_bytes(self.key.verify_key.encode())
            .end_cell()
        )
        self.state_init = StateInit(code=code, data=data)
        self.address = Address((workchain, self.state_init.serialize().hash))
        corpus.register(label, self.address, code.hash.hex())

    async def seqno(self):
        from pytosiq_core import Cell

        state = await self.corpus.state(self.address)
        if not state.data:
            return 0
        return Cell.one_from_boc(state.data).begin_parse().load_uint(32)

    def body(self, seqno, messages, valid_until):
        from pytosiq_core import Builder

        unsigned = (
            Builder()
            .store_int(self.corpus.global_id, 32)
            .store_uint(SUBWALLET, 32)
            .store_uint(valid_until, 32)
            .store_uint(seqno, 32)
        )
        for mode, message in messages:
            unsigned.store_uint(mode, 8).store_ref(message.serialize())
        unsigned = unsigned.end_cell()
        signature = self.key.sign(unsigned.hash).signature
        return Builder().store_bytes(signature).store_cell(unsigned).end_cell()

    async def send(self, name, contract, messages, expect="accepted", deploy=False,
                   watch=()):
        seqno = await self.seqno()
        valid_until = int(time.time()) + 600
        await self.corpus.external(
            name,
            contract,
            self.address,
            self.body(seqno, messages, valid_until),
            init=self.state_init if deploy else None,
            expect=expect,
            watch=watch,
        )
        self.corpus.steps[-1].update(
            {"sender": self.label, "wallet_seqno": seqno, "modes": [m for m, _ in messages]}
        )
        write(
            self.corpus.root / "steps.json",
            {"steps": self.corpus.steps, "accounts": self.corpus.accounts},
        )

    def message(self, dest, value, bounce, body=None, init=None):
        return self.corpus.internal(self.address, dest, value, bounce, body, init)


def address_of(code, data, workchain=-1):
    from pytosiq_core import Address, StateInit

    init = StateInit(code=code, data=data)
    return init, Address((workchain, init.serialize().hash))


def pool_data(owner, validator):
    from pytosiq_core import Builder

    return Builder().store_address(owner).store_address(validator).end_cell()


def new_stake_body(query_id, stake, well_formed=True):
    from pytosiq_core import Builder

    body = Builder().store_uint(POOL_NEW_STAKE, 32).store_uint(query_id, 64).store_coins(stake)
    if not well_formed:
        return body.store_uint(1, 16).end_cell()
    public_key = Builder().store_bytes(digest("stake public key")).end_cell()
    signature = Builder().store_bytes(digest("stake signature")).end_cell()
    return (
        body.store_uint(1, 16)
        .store_ref(public_key)
        .store_uint(int(time.time()), 32)
        .store_uint(0x10000, 32)
        .store_bytes(digest("stake adnl"))
        .store_ref(signature)
        .end_cell()
    )


def op_body(op, query_id, extra=None):
    from pytosiq_core import Builder

    body = Builder().store_uint(op, 32).store_uint(query_id, 64)
    if extra is not None:
        extra(body)
    return body.end_cell()


def agent_data(owner, public_key, deployment_id, max_per_tx, daily_limit, timeout):
    from pytosiq_core import Builder

    policy = (
        Builder()
        .store_coins(max_per_tx)
        .store_coins(daily_limit)
        .store_uint(timeout, 64)
        .store_uint(0, 2)
        .end_cell()
    )
    return (
        Builder()
        .store_address(owner)
        .store_bytes(public_key)
        .store_bytes(deployment_id)
        .store_uint(0, 64)
        .store_uint(0, 32)
        .store_uint(0, 32)
        .store_coins(0)
        .store_ref(policy)
        .end_cell()
    )


class Agent:
    def __init__(self, corpus, code, owner, label):
        self.corpus = corpus
        self.controller = key(label + " controller 0")
        self.epoch, self.seqno = 0, 0
        self.init, self.address = address_of(
            code,
            agent_data(
                owner,
                self.controller.verify_key.encode(),
                digest(label + " deployment"),
                1000 * TOS,
                5000 * TOS,
                3600,
            ),
        )
        corpus.register(label, self.address, code.hash.hex())

    def header(self, op, valid_until):
        from pytosiq_core import Builder

        return (
            Builder()
            .store_uint(op, 32)
            .store_int(self.corpus.global_id, 32)
            .store_uint(self.epoch, 64)
            .store_uint(self.seqno, 32)
            .store_uint(valid_until, 32)
        )

    def signed(self, payload):
        from pytosiq_core import Builder

        binding = (
            Builder()
            .store_bytes(AGENT_DOMAIN)
            .store_int(self.corpus.global_id, 32)
            .store_int(self.address.wc, 8)
            .store_bytes(self.address.hash_part)
            .store_bytes(payload.hash)
            .end_cell()
        )
        signature = self.controller.sign(binding.hash).signature
        return Builder().store_bytes(signature).store_cell(payload).end_cell()

    async def act(self, name, op, fill, expect="accepted", watch=(), advances=True):
        valid_until = int(time.time()) + 300
        payload = self.header(op, valid_until)
        fill(payload)
        await self.corpus.external(
            name, "agent account", self.address, self.signed(payload.end_cell()),
            expect=expect, watch=watch,
        )
        if advances:
            self.seqno += 1


def escrow_data(creator, agent, verifier, budget, deadline, review_period,
                fallback_bps=0, attestor=None):
    from pytosiq_core import Builder

    def maybe_address(builder, value):
        if value is None:
            return builder.store_uint(0, 1).store_uint(0, 2)
        return builder.store_uint(1, 1).store_address(value)

    permission = (
        Builder()
        .store_bytes(digest("permission"))
        .store_uint(0, 256)
        .store_uint(fallback_bps, 16)
        .store_uint(0, 64)
        .end_cell()
    )
    attestation = Builder().store_uint(1 if attestor else 0, 1)
    attestation.store_bytes(attestor if attestor else bytes(32))
    hashes = (
        Builder()
        .store_uint(0, 256)
        .store_uint(0, 256)
        .store_bytes(digest("policy"))
        .store_uint(review_period, 32)
        .store_uint(0, 64)
        .store_ref(permission)
        .store_ref(attestation.end_cell())
        .end_cell()
    )
    builder = Builder().store_address(creator)
    maybe_address(builder, agent)
    maybe_address(builder, verifier)
    return (
        builder.store_coins(budget)
        .store_uint(deadline, 64)
        .store_uint(0, 8)
        .store_ref(hashes)
        .end_cell()
    )


async def run_wallets(c, codes):
    """Wallet v3 and the Genesis simple wallet across their whole operation set."""
    from pytosiq_core import Address, Builder

    v3 = codes["wallet_v3"]
    bootstrap = WalletV3(c, v3, "bootstrap wallet")
    operator = WalletV3(c, v3, "operator wallet")
    owner = WalletV3(c, v3, "pool owner wallet")
    spender = WalletV3(c, v3, "send-mode wallet")
    drain = WalletV3(c, v3, "carry-all wallet")
    destroy = WalletV3(c, v3, "self-destruct wallet")
    missing = Address((-1, digest("never deployed")))
    credit_only = Address((-1, digest("credit-only account")))

    # Credit-only funding of an uninitialized address, then the wallet's own
    # external message with its StateInit activates it (the #97 bootstrap).
    await c.main_send("fund bootstrap address", "wallet v3", bootstrap.address,
                      200 * TOS, False, expect="credit to uninitialized account")
    await bootstrap.send(
        "bootstrap self-deployment and first transfer", "wallet v3",
        [(3, bootstrap.message(operator.address, 60 * TOS, False))],
        deploy=True, watch=(operator.address,),
    )
    # Deployment by an internal StateInit from the Genesis simple wallet.
    await c.main_send("deploy operator by StateInit", "wallet v3", operator.address,
                      10 * TOS, False, init=operator.state_init)
    await c.main_send("deploy owner by StateInit", "wallet v3", owner.address,
                      200 * TOS, False, init=owner.state_init)
    await c.main_send("deploy send-mode wallet", "wallet v3", spender.address,
                      100 * TOS, False, init=spender.state_init)
    await c.main_send("deploy carry-all wallet", "wallet v3", drain.address,
                      5 * TOS, False, init=drain.state_init)
    await c.main_send("deploy self-destruct wallet", "wallet v3", destroy.address,
                      5 * TOS, False, init=destroy.state_init)
    # Simple wallet send modes on the Genesis wallet.
    await c.main_send("simple wallet mode 1", "simple wallet", spender.address,
                      TOS, True, mode=1)
    await c.main_send("simple wallet mode 0 bounce from missing", "simple wallet",
                      missing, TOS // 10, True, mode=0, watch=c.main.address,
                      expect="bounced by the missing account")

    comment = Builder().store_uint(0, 32).store_string("corpus").end_cell()
    main = c.main.address
    for mode, label in [(0, "mode 0"), (1, "mode 1 fees apart"), (3, "mode 3")]:
        await spender.send(f"wallet v3 {label}", "wallet v3",
                           [(mode, spender.message(main, TOS // 10, True, comment))],
                           watch=(main,))
    await spender.send(
        "wallet v3 mode 2 skips an unaffordable message", "wallet v3",
        [(2, spender.message(main, 10_000 * TOS, True)),
         (3, spender.message(main, TOS // 10, True))],
        expect="first action skipped, second sent", watch=(main,),
    )
    await spender.send(
        "wallet v3 unaffordable message fails the action phase", "wallet v3",
        [(0, spender.message(main, 10_000 * TOS, True))],
        expect="action phase failure",
    )
    await spender.send(
        "wallet v3 mode 16 bounce-on-action-failure", "wallet v3",
        [(16, spender.message(main, 10_000 * TOS, True))],
        expect="action phase failure",
    )
    await spender.send(
        "wallet v3 mode 64 from an external", "wallet v3",
        [(64, spender.message(main, 0, True))],
        expect="action phase failure: an external carries no value",
    )
    await spender.send(
        "wallet v3 four messages", "wallet v3",
        [(3, spender.message(main, TOS // 100, True)),
         (3, spender.message(owner.address, TOS // 100, False)),
         (1, spender.message(operator.address, TOS // 100, True)),
         (0, spender.message(spender.address, TOS // 100, True))],
        watch=(main, owner.address, operator.address),
    )
    await spender.send(
        "wallet v3 bounceable to a missing account", "wallet v3",
        [(3, spender.message(missing, TOS // 10, True))],
        expect="bounced back", watch=(spender.address,),
    )
    await spender.send(
        "wallet v3 non-bounceable creates an uninitialized account", "wallet v3",
        [(3, spender.message(credit_only, TOS // 10, False))],
        watch=(credit_only,),
    )
    await drain.send(
        "wallet v3 mode 128 carries the whole balance", "wallet v3",
        [(128, drain.message(main, 0, True))], watch=(main,),
    )
    await destroy.send(
        "wallet v3 mode 160 carries all and deletes the account", "wallet v3",
        [(160, destroy.message(main, 0, True))], watch=(main,),
    )
    return {"bootstrap": bootstrap, "operator": operator, "owner": owner,
            "spender": spender, "missing": missing}


async def run_pool(c, codes, wallets):
    """The single-nominator pool with its owner and validator controller."""
    from pytosiq_core import Builder

    operator, owner, spender = wallets["operator"], wallets["owner"], wallets["spender"]
    controller2 = WalletV3(c, codes["wallet_v3"], "rotated pool controller")
    await c.main_send("deploy rotated controller", "wallet v3", controller2.address,
                      20 * TOS, False, init=controller2.state_init)
    init, pool = address_of(codes["pool"], pool_data(owner.address, operator.address))
    c.register("single-nominator pool", pool, codes["pool"].hash.hex())

    await operator.send(
        "operator deploys the pool (2 TOS)", "single-nominator pool",
        [(3, operator.message(pool, 2 * TOS, False, init=init))], watch=(pool,),
    )
    await owner.send("owner deposits 100 TOS", "single-nominator pool",
                     [(3, owner.message(pool, 100 * TOS, True))], watch=(pool,))

    async def from_wallet(wallet, name, body, value, expect, bounce_back=False):
        watch = (pool, wallet.address) if bounce_back else (pool,)
        await wallet.send(name, "single-nominator pool",
                          [(3, wallet.message(pool, value, True, body))],
                          expect=expect, watch=watch)

    await from_wallet(operator, "controller new-stake with query id 0",
                      new_stake_body(0, 10 * TOS), 2 * TOS,
                      "exit 0x2001, bounced", True)
    await from_wallet(operator, "controller new-stake below the elector fee",
                      new_stake_body(1, 10 * TOS), TOS,
                      "exit 0x2005, bounced", True)
    await from_wallet(operator, "controller new-stake beyond the balance",
                      new_stake_body(2, 10_000 * TOS), 2 * TOS,
                      "exit 0x2004, bounced", True)
    await from_wallet(operator, "controller new-stake with a malformed bid",
                      new_stake_body(3, 10 * TOS, well_formed=False), 2 * TOS,
                      "cell underflow, bounced", True)
    async def reply_to_pool(name):
        # The elector's (or a bounce's) answer is a second pool transaction.
        # The first poll may already have observed it, so wait a bounded time
        # for a later pool transaction instead of requiring one.
        delivered = c.steps[-1]["delivered"][pool.to_str(False)]
        try:
            async with asyncio.timeout(8):
                lt = await c.wait_lt(pool, delivered, name)
        except TimeoutError:
            lt = None
        c.steps[-1]["reply_lt"] = lt

    await from_wallet(operator, "controller new-stake forwarded to the elector",
                      new_stake_body(4, 10 * TOS), 2 * TOS,
                      "forwarded; the elector returns the stake")
    await reply_to_pool("elector stake return")
    await from_wallet(operator, "controller recover-stake", op_body(POOL_RECOVER, 5),
                      2 * TOS, "forwarded; the elector answers without a stake")
    await reply_to_pool("elector recover answer")
    await from_wallet(owner, "owner withdraws 5 TOS",
                      op_body(POOL_WITHDRAW, 6, lambda b: b.store_coins(5 * TOS)),
                      TOS, "payout to the owner")
    await from_wallet(owner, "owner withdraws zero",
                      op_body(POOL_WITHDRAW, 7, lambda b: b.store_coins(0)),
                      TOS, "exit 0x2004, bounced", True)
    await from_wallet(owner, "owner rotates the controller",
                      op_body(POOL_CHANGE_VALIDATOR, 8,
                              lambda b: b.store_address(controller2.address)),
                      TOS, "validator address replaced")
    await from_wallet(operator, "retired controller new-stake is ignored",
                      new_stake_body(9, 10 * TOS), 2 * TOS, "no action")
    await from_wallet(controller2, "rotated controller recover-stake",
                      op_body(POOL_RECOVER, 10), 2 * TOS, "forwarded")
    await reply_to_pool("elector recover answer to the rotated controller")
    raw = Builder().store_uint(0x18, 6).store_address(wallets["missing"]).store_coins(
        TOS // 10
    ).store_uint(0, 1 + 4 + 4 + 64 + 32 + 1 + 1).end_cell()
    await from_wallet(owner, "owner raw send to a missing account",
                      op_body(POOL_SEND_RAW, 11,
                              lambda b: b.store_uint(1, 8).store_ref(raw)),
                      TOS, "bounced back and ignored")
    await reply_to_pool("bounce of the raw send")
    await from_wallet(owner, "owner upgrade to the same code",
                      op_body(POOL_UPGRADE, 12, lambda b: b.store_ref(codes["pool"])),
                      TOS, "set_code")
    await from_wallet(owner, "owner upgrade without code",
                      op_body(POOL_UPGRADE, 13), TOS,
                      "cell underflow, bounced", True)
    await from_wallet(spender, "third party new-stake is ignored",
                      new_stake_body(14, 10 * TOS), 2 * TOS, "no action")
    await from_wallet(spender, "empty body deposit", None, TOS, "credit only")
    w = Builder().store_uint(0, 32).store_string("w").end_cell()
    await from_wallet(owner, "owner withdraws everything by the w comment", w,
                      TOS, "payout to the owner")
    return pool


async def run_agent_and_escrow(c, codes, wallets):
    from pytosiq_core import Builder

    creator = WalletV3(c, codes["wallet_v3"], "task creator wallet")
    worker = WalletV3(c, codes["wallet_v3"], "task agent wallet")
    verifier = WalletV3(c, codes["wallet_v3"], "task verifier wallet")
    agent_owner = WalletV3(c, codes["wallet_v3"], "agent owner wallet")
    for wallet, amount in [(creator, 400), (worker, 50), (verifier, 20), (agent_owner, 100)]:
        await c.main_send(f"deploy {wallet.label}", "wallet v3", wallet.address,
                          amount * TOS, False, init=wallet.state_init)

    agent = Agent(c, codes["agent"], agent_owner.address, "agent account")
    await agent_owner.send(
        "owner deploys the Agent Account (60 TOS)", "agent account",
        [(3, agent_owner.message(agent.address, 60 * TOS, False, init=agent.init))],
        watch=(agent.address,),
    )
    now = await c.now()
    escrows = {}

    async def deploy_escrow(label, agent_address, verifier_address, budget, value,
                            deadline, review=3600, attestor=None):
        init, address = address_of(
            codes["escrow"],
            escrow_data(creator.address, agent_address, verifier_address, budget,
                        deadline, review, attestor=attestor),
        )
        c.register(label, address, codes["escrow"].hash.hex())
        await creator.send(f"creator deploys {label}", "task escrow",
                           [(3, creator.message(address, value, False, init=init))],
                           watch=(address,))
        escrows[label] = address
        return address

    async def call(wallet, label, name, body, expect, value=TOS, bounce_back=False):
        address = escrows[label]
        watch = (address, wallet.address) if bounce_back else (address,)
        await wallet.send(name, "task escrow",
                          [(3, wallet.message(address, value, True, body))],
                          expect=expect, watch=watch)

    def result_body(query):
        return op_body(TASK_RESULT, query,
                       lambda b: b.store_bytes(digest("result")).store_bytes(digest("evidence")))

    open_task = await deploy_escrow("open task escrow", None, None, 20 * TOS, 25 * TOS,
                                    now + 3000)
    assigned = await deploy_escrow("assigned task escrow", worker.address, None,
                                   10 * TOS, 12 * TOS, now + 3000)
    cancelled = await deploy_escrow("cancelled task escrow", None, None, 5 * TOS,
                                    6 * TOS, now + 3000)
    rejected = await deploy_escrow("rejected task escrow", worker.address, None,
                                   5 * TOS, 6 * TOS, now + 3000)
    disputed = await deploy_escrow("verified task escrow", None, verifier.address,
                                   10 * TOS, 12 * TOS, now + 3000)
    short_review = await deploy_escrow("short review escrow", None, None, 5 * TOS,
                                       6 * TOS, now + 3000, review=60)
    underfunded = await deploy_escrow("underfunded escrow", None, None, 50 * TOS,
                                      6 * TOS, now + 3000)
    # Short deadlines last, from a fresh block time; act on them at once.
    expiry = await c.now() + 90
    expiring = await deploy_escrow("expiring open task escrow", None, None, 5 * TOS,
                                   6 * TOS, expiry)
    expiring2 = await deploy_escrow("expiring accepted task escrow", worker.address,
                                    None, 5 * TOS, 6 * TOS, expiry)
    del cancelled, rejected, disputed, expiring, expiring2, short_review, underfunded
    await call(worker, "expiring accepted task escrow", "assigned agent accepts early",
               op_body(TASK_ACCEPT, 27), "accepted")
    await call(worker, "expiring open task escrow", "timeout before the deadline",
               op_body(TASK_TIMEOUT, 28), "exit 109, bounced", bounce_back=True)

    # The Agent Account works the open task through its controller.
    await agent.act(
        "agent task send claims the open task", AGENT_TASK_SEND,
        lambda b: b.store_address(open_task).store_coins(TOS // 2).store_ref(
            op_body(TASK_CLAIM, 1)
        ),
        watch=(open_task,),
    )
    await call(worker, "open task escrow", "second claim is refused",
               op_body(TASK_CLAIM, 2), "exit 115, bounced", bounce_back=True)
    await call(worker, "open task escrow", "result from a non-agent is refused",
               result_body(3), "exit 103, bounced", bounce_back=True)
    await agent.act(
        "agent task send submits the result", AGENT_TASK_SEND,
        lambda b: b.store_address(open_task).store_coins(TOS // 2).store_ref(result_body(4)),
        watch=(open_task,),
    )
    await call(worker, "open task escrow", "settle by a non-creator is refused",
               op_body(TASK_SETTLE, 5, lambda b: b.store_coins(TOS)),
               "exit 105, bounced", bounce_back=True)
    await call(creator, "open task escrow", "settle above the budget is refused",
               op_body(TASK_SETTLE, 6, lambda b: b.store_coins(30 * TOS)),
               "exit 106, bounced", bounce_back=True)
    await call(creator, "open task escrow", "dispute without a verifier is refused",
               op_body(TASK_DISPUTE, 7, lambda b: b.store_bytes(digest("dispute"))),
               "exit 121, bounced", bounce_back=True)
    await call(creator, "open task escrow", "creator settles 15 TOS to the agent",
               op_body(TASK_SETTLE, 8, lambda b: b.store_coins(15 * TOS)),
               "payout and remainder")
    await call(creator, "open task escrow", "unknown operation is refused",
               op_body(0x54415399, 9), "exit 111, bounced", bounce_back=True)

    # The assigned task with an attestor configured before acceptance.
    attestor = key("attestor")
    await call(creator, "assigned task escrow", "creator sets the attestor key",
               op_body(TASK_ROTATE_ATTESTOR, 10,
                       lambda b: b.store_bytes(attestor.verify_key.encode())),
               "attestor configured")
    await call(creator, "assigned task escrow", "attestor rotation while frozen is refused",
               op_body(TASK_ROTATE_ATTESTOR, 11,
                       lambda b: b.store_bytes(key("attestor 2").verify_key.encode())),
               "exit 130, bounced", bounce_back=True)
    await call(worker, "assigned task escrow", "assigned agent accepts",
               op_body(TASK_ACCEPT, 12), "accepted")
    await call(worker, "assigned task escrow", "assigned agent submits the result",
               result_body(13), "result submitted")
    payout = 7 * TOS
    domain = (
        Builder()
        .store_uint(TASK_SETTLE_DOMAIN, 32)
        .store_int(c.global_id, 32)
        .store_int(assigned.wc, 8)
        .store_bytes(assigned.hash_part)
        .store_bytes(digest("result"))
        .store_coins(payout)
        .end_cell()
    )
    signature = attestor.sign(domain.hash).signature
    await call(creator, "assigned task escrow", "settle with a wrong attestor signature",
               op_body(TASK_SETTLE, 14,
                       lambda b: b.store_coins(payout + 1).store_bytes(signature)),
               "exit 127, bounced", bounce_back=True)
    await call(creator, "assigned task escrow", "settle with the attestor signature",
               op_body(TASK_SETTLE, 15, lambda b: b.store_coins(payout).store_bytes(signature)),
               "payout and remainder")
    await call(creator, "assigned task escrow", "attestor revoked after settlement",
               op_body(TASK_REVOKE_ATTESTOR, 16), "attestor dropped")

    await call(creator, "cancelled task escrow", "creator cancels the open task",
               op_body(TASK_CANCEL, 17), "refund")
    await call(creator, "cancelled task escrow", "second cancel is refused",
               op_body(TASK_CANCEL, 18), "exit 107, bounced", bounce_back=True)
    await call(worker, "rejected task escrow", "assigned agent rejects",
               op_body(TASK_REJECT, 19), "refund")

    await call(worker, "verified task escrow", "agent claims the verified task",
               op_body(TASK_CLAIM, 20), "claimed")
    await call(worker, "verified task escrow", "agent submits the result",
               result_body(21), "result submitted")
    await call(creator, "verified task escrow", "creator disputes",
               op_body(TASK_DISPUTE, 22, lambda b: b.store_bytes(digest("dispute"))),
               "disputed")
    await call(creator, "verified task escrow", "resolve by a non-verifier is refused",
               op_body(TASK_RESOLVE, 23, lambda b: b.store_coins(TOS)),
               "exit 124, bounced", bounce_back=True)
    await call(verifier, "verified task escrow", "verifier resolves 4 TOS",
               op_body(TASK_RESOLVE, 24, lambda b: b.store_coins(4 * TOS)),
               "payout and remainder")

    await call(worker, "short review escrow", "claim with a short review period",
               op_body(TASK_CLAIM, 25), "exit 132, bounced", bounce_back=True)
    await call(worker, "underfunded escrow", "claim of an underfunded task",
               op_body(TASK_CLAIM, 26), "exit 133, bounced", bounce_back=True)

    # Agent Account controller and owner paths.
    await agent.act(
        "agent native send", AGENT_NATIVE_SEND,
        lambda b: b.store_address(worker.address).store_coins(TOS),
        watch=(worker.address,),
    )
    deployed = WalletV3(c, codes["wallet_v3"], "agent-deployed wallet")
    await agent.act(
        "agent deploy send", AGENT_DEPLOY_SEND,
        lambda b: b.store_address(deployed.address).store_coins(TOS)
        .store_ref(deployed.state_init.serialize()).store_ref(Builder().end_cell()),
        watch=(deployed.address,),
    )
    await agent.act(
        "agent checked call bounced by its target", AGENT_CHECKED_CALL,
        lambda b: b.store_address(open_task).store_coins(TOS // 10).store_uint(3, 8)
        .store_ref(op_body(0x54415399, 30)),
        watch=(open_task,), expect="target refuses; the bounce is ignored",
    )
    await agent.act("agent cancels a sequence number", AGENT_CANCEL_SEQNO, lambda b: None)

    async def owner_call(wallet, name, body, expect, bounce_back=False):
        watch = (agent.address, wallet.address) if bounce_back else (agent.address,)
        await wallet.send(name, "agent account",
                          [(3, wallet.message(agent.address, TOS, True, body))],
                          expect=expect, watch=watch)

    await owner_call(
        agent_owner, "owner updates the policy",
        op_body(AGENT_UPDATE_POLICY, 31,
                lambda b: b.store_coins(2000 * TOS).store_coins(6000 * TOS)
                .store_uint(1800, 64).store_uint(1, 1).store_bytes(digest("metadata"))
                .store_uint(0, 1)),
        "policy replaced",
    )
    await owner_call(
        agent_owner, "owner policy with daily limit below the per-send limit",
        op_body(AGENT_UPDATE_POLICY, 32,
                lambda b: b.store_coins(10 * TOS).store_coins(TOS).store_uint(60, 64)
                .store_uint(0, 2)),
        "exit 1701, bounced", True,
    )
    await owner_call(
        worker, "policy update from a non-owner",
        op_body(AGENT_UPDATE_POLICY, 33,
                lambda b: b.store_coins(TOS).store_coins(TOS).store_uint(60, 64)
                .store_uint(0, 2)),
        "exit 1702, bounced", True,
    )
    await owner_call(agent_owner, "owner unknown operation",
                     op_body(0x414750FF, 34), "exit 1703, bounced", True)
    rotated = key("agent account controller 1")
    await owner_call(
        agent_owner, "owner rotates the controller",
        op_body(AGENT_ROTATE_CONTROLLER, 35,
                lambda b: b.store_bytes(rotated.verify_key.encode())),
        "controller epoch and sequence advance",
    )
    agent.controller, agent.epoch, agent.seqno = rotated, agent.epoch + 1, agent.seqno + 1
    await agent.act(
        "rotated controller native send", AGENT_NATIVE_SEND,
        lambda b: b.store_address(worker.address).store_coins(TOS),
        watch=(worker.address,),
    )
    # A value below the balance by more than the storage fee the transaction
    # deducts first (so it is accepted), and by less than the forwarding and
    # compute reserve checked after acceptance. The storage fee is not known
    # in advance, so widen the margin while the liteserver refuses the
    # external before acceptance; a refused external leaves no trace.
    for margin in (100_000, 1_000_000, 4_000_000, 10_000_000, 25_000_000):
        balance = (await c.state(agent.address)).balance
        try:
            await agent.act(
                "native send of the whole balance fails after acceptance",
                AGENT_NATIVE_SEND,
                lambda b, v=balance - margin: b.store_address(worker.address).store_coins(v),
                expect="exit 1711 after the sequence commit",
            )
            c.steps[-1]["margin_nanotos"] = margin
            break
        except Exception as error:
            if "exitcode=1711" not in str(error):
                raise
    else:
        raise RuntimeError("no margin reached the post-acceptance failure")

    # Deadlines: wait for the short ones to pass, then time both tasks out.
    async with asyncio.timeout_at(c.deadline):
        while await c.now() <= expiry + 2:
            await asyncio.sleep(1)
    await call(worker, "expiring open task escrow", "timeout of the open task",
               op_body(TASK_TIMEOUT, 36), "refund, expired")
    await call(worker, "expiring accepted task escrow", "timeout of the accepted task",
               op_body(TASK_TIMEOUT, 37), "refund, expired")
    await call(worker, "assigned task escrow", "accept after settlement is refused",
               op_body(TASK_ACCEPT, 38), "exit 100, bounced", bounce_back=True)
    return agent


def capture(args, root, node, first, last):
    """Capture the corpus window from a native liteserver."""
    config = root / "capture-lite-client.json"
    config.write_text(node.liteserver_config.to_json())
    output = root / "capture"
    command = [
        sys.executable,
        str(CAPTURE),
        "--lite-client",
        str(args.snapshot / "build" / "lite-client" / "lite-client"),
        "--global-config",
        str(config),
        "--liteserver",
        "0",
        "--first",
        str(first),
        "--count",
        str(last - first + 1),
        "--output",
        str(output),
    ]
    result = subprocess.run(
        command, check=False, capture_output=True, text=True, timeout=1800
    )
    (root / "capture.log").write_text(result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError(f"corpus capture failed: {result.stderr[-2000:]}")
    return json.loads(result.stdout.strip().splitlines()[-1])


async def exercise_contract_corpus(args, root, workload, cpp_nodes, deadline):
    handles = workload.handles
    if handles is None:
        raise RuntimeError("The contract corpus needs the finished roundtrip wallets")
    directory = root / "contract-corpus"
    directory.mkdir()
    profile = json.loads(Path(args.genesis_profile).read_text())
    codes = contract_codes()
    client = handles["client"]
    c = Corpus(directory, client, handles["wallet"], int(profile["global_id"]), deadline)
    c.register("genesis simple wallet", handles["wallet"].address, SIMPLE_WALLET)
    first = (await client.get_masterchain_info()).last.seqno + 1
    started = time.time()
    wallets = await run_wallets(c, codes)
    pool = await run_pool(c, codes, wallets)
    agent = await run_agent_and_escrow(c, codes, wallets)
    # Let bounces and elector replies land before the window closes.
    await asyncio.sleep(6)
    last = (await client.get_masterchain_info()).last.seqno
    summary = capture(args, directory, cpp_nodes[0], first, last)
    record = {
        "status": "contract_corpus_captured",
        "window": [first, last],
        "steps": len(c.steps),
        "accounts": c.accounts,
        "codes": {
            "wallet_v3": codes["wallet_v3"].hash.hex(),
            "single_nominator_pool": codes["pool"].hash.hex(),
            "agent_account": codes["agent"].hash.hex(),
            "task_escrow": codes["escrow"].hash.hex(),
        },
        "pool": pool.to_str(False),
        "agent": agent.address.to_str(False),
        "capture": summary,
        "started_at_unix": started,
        "finished_at_unix": time.time(),
    }
    write(directory / "result.json", record)
    # Follow-up cross-workchain traffic so later candidates of both
    # implementations also carry the new accounts' masterchain state.
    await workload.traffic(client, handles["routes"], deadline, label="after-contract-corpus")
    return record
