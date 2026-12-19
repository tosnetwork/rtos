// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Credit, storage, compute, action and bounce phase combinations under the
//! target network configuration, compared with the native reference.
//!
//! The configuration is the one in the pinned epoch-8 zero state, with only
//! ConfigParam8 set to version 16 or 17 and, for special placements, the
//! account added to ConfigParam31. Every case is one ordinary transaction. The
//! axes are: version, account placement (basechain, masterchain, special),
//! account state (none, uninit, active, frozen), balance and storage debt
//! derived from the configured freeze and delete limits, the inbound message
//! (bounce flag, value, bounced flag, state init, external) and, when code
//! runs, the contract behaviour (accept, throw, no accept, out of gas and
//! outbound messages that send everything, delete the account, carry the
//! inbound value, fail for lack of funds with and without the bounce or ignore
//! flags, reserve then send, or send then throw).
//!
//! `data/phase-matrix.tsv` holds the native effects of every case, bound to the
//! context by a digest. Export the contexts with `RTOS_PHASE_MATRIX_EXPORT` and
//! refresh the fixture with `ci/conformance/phase_matrix_reference.py`.
use crate::{
    BlockchainConfig, ExecuteParams, ExecutorError, OrdinaryTransactionExecutor,
    TransactionExecutor,
};
use rtos_block::{
    base64_encode, read_single_root_boc, sha256_digest, write_boc, AccStatusChange, Account,
    AccountId, BuilderData, Cell, ConfigParam31, ConfigParam8, ConfigParamEnum, ConfigParams,
    CurrencyCollection, Deserializable, ExternalInboundMessageHeader, GetRepresentationHash,
    HashUpdate, IBitstring, InternalMessageHeader, Message, MsgAddressInt, MsgAddressIntOrNone,
    Serializable, ShardAccount, ShardStateUnsplit, SliceData, StateInit, TrBouncePhase,
    TrComputePhase, TransactionDescr, UInt256, LT_ALIGN,
};
use std::collections::{BTreeMap, BTreeSet};

const ZEROSTATE: &[u8] =
    include_bytes!("../../../rtos/src/tests/static/target-network-epoch8/zerostate.boc");
const FIXTURE: &str = include_str!("data/phase-matrix.tsv");
// Native effects on the collator and validator path where it differs from the
// transaction emulator: the emulator creates a missing account without
// unpacking it, so a missing account at a ConfigParam31 address is not special
// there, while block production and validation treat it as special.
const NODE_PATH: &str = include_str!("data/phase-matrix-node-path.tsv");
const NOW: u32 = 1_795_345_200;
const LT: u64 = 2_000_000;
const SEED: &str = "5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d";
const TOS: u64 = 1_000_000_000;

fn target_config() -> ConfigParams {
    let root = read_single_root_boc(ZEROSTATE).unwrap();
    let state = ShardStateUnsplit::construct_from_cell(root).unwrap();
    state.read_custom().unwrap().unwrap().config
}

fn b64(cell: &Cell) -> String {
    base64_encode(write_boc(cell).unwrap())
}

#[derive(Clone, Copy, PartialEq)]
enum Placement {
    Base,
    Master,
    Special,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    None,
    Uninit,
    Active,
    Frozen,
}

/// Balance and storage debt of the account before the transaction.
#[derive(Clone, Copy)]
struct Tier {
    name: &'static str,
    balance: u64,
    extra: bool,
    due: u64,
    // Seconds since storage was last paid.
    unpaid: u32,
}

#[derive(Clone, Copy)]
struct Inbound {
    name: &'static str,
    external: bool,
    bounce: bool,
    bounced: bool,
    value: u64,
    init: bool,
}

#[derive(Clone, Copy)]
struct Program {
    name: &'static str,
    source: &'static str,
    // Value of the prepared outbound message.
    out_value: u64,
}

const INBOUNDS: [Inbound; 9] = [
    Inbound {
        name: "int-nb-small",
        external: false,
        bounce: false,
        bounced: false,
        value: 1_000_000,
        init: false,
    },
    Inbound {
        name: "int-nb-large",
        external: false,
        bounce: false,
        bounced: false,
        value: TOS,
        init: false,
    },
    Inbound {
        name: "int-b-zero",
        external: false,
        bounce: true,
        bounced: false,
        value: 0,
        init: false,
    },
    Inbound {
        name: "int-b-small",
        external: false,
        bounce: true,
        bounced: false,
        value: 1_000_000,
        init: false,
    },
    Inbound {
        name: "int-b-large",
        external: false,
        bounce: true,
        bounced: false,
        value: TOS,
        init: false,
    },
    Inbound {
        name: "int-bounced",
        external: false,
        bounce: false,
        bounced: true,
        value: 100_000_000,
        init: false,
    },
    Inbound {
        name: "int-b-init",
        external: false,
        bounce: true,
        bounced: false,
        value: TOS,
        init: true,
    },
    Inbound { name: "ext", external: true, bounce: false, bounced: false, value: 0, init: false },
    Inbound {
        name: "ext-init",
        external: true,
        bounce: false,
        bounced: false,
        value: 0,
        init: true,
    },
];

const SEND: &str = "PUSHROOT CTOS LDREF DROP";
const PROGRAMS: [Program; 12] = [
    Program { name: "ok", source: "ACCEPT", out_value: 0 },
    Program { name: "throw", source: "ACCEPT THROW 100", out_value: 0 },
    Program { name: "noaccept", source: "THROW 100", out_value: 0 },
    Program { name: "oog", source: "ACCEPT AGAINEND PUSHINT 1 DROP", out_value: 0 },
    Program { name: "send128", source: "ACCEPT PUSHROOT CTOS LDREF DROP PUSHINT 128 SENDRAWMSG", out_value: 0 },
    Program { name: "send160", source: "ACCEPT PUSHROOT CTOS LDREF DROP PUSHINT 160 SENDRAWMSG", out_value: 0 },
    Program { name: "send64", source: "ACCEPT PUSHROOT CTOS LDREF DROP PUSHINT 64 SENDRAWMSG", out_value: 0 },
    Program { name: "send-fail0", source: "ACCEPT PUSHROOT CTOS LDREF DROP PUSHINT 0 SENDRAWMSG", out_value: 1_000_000 * TOS },
    Program { name: "send-fail16", source: "ACCEPT PUSHROOT CTOS LDREF DROP PUSHINT 16 SENDRAWMSG", out_value: 1_000_000 * TOS },
    Program { name: "send-ignore2", source: "ACCEPT PUSHROOT CTOS LDREF DROP PUSHINT 2 SENDRAWMSG", out_value: 1_000_000 * TOS },
    Program { name: "reserve-send128", source: "ACCEPT PUSHINT 500000000 PUSHINT 0 RAWRESERVE PUSHROOT CTOS LDREF DROP PUSHINT 128 SENDRAWMSG", out_value: 0 },
    Program { name: "send-throw", source: "ACCEPT PUSHROOT CTOS LDREF DROP PUSHINT 0 SENDRAWMSG THROW 101", out_value: 100_000_000 },
];

fn tiers(config: &ConfigParams, masterchain: bool) -> Vec<Tier> {
    let prices = config.gas_prices(masterchain).unwrap();
    let freeze = prices.freeze_due_limit;
    let delete = prices.delete_due_limit;
    assert!(0 < freeze && freeze < delete, "configured limits must order freeze before delete");
    vec![
        Tier { name: "rich-paid", balance: 10 * TOS, extra: false, due: 0, unpaid: 0 },
        Tier { name: "rich-due", balance: 10 * TOS, extra: false, due: 1_000_000, unpaid: 0 },
        Tier {
            name: "rich-accrued",
            balance: 10 * TOS,
            extra: false,
            due: 0,
            unpaid: 10 * 365 * 86_400,
        },
        Tier { name: "exact-due", balance: 5_000_000, extra: false, due: 5_000_000, unpaid: 0 },
        Tier { name: "one-short", balance: 4_999_999, extra: false, due: 5_000_000, unpaid: 0 },
        Tier { name: "low-under-freeze", balance: 1_000, extra: false, due: freeze, unpaid: 0 },
        Tier { name: "low-over-freeze", balance: 1_000, extra: false, due: freeze + 1, unpaid: 0 },
        Tier { name: "zero-over-delete", balance: 0, extra: false, due: delete + 1, unpaid: 0 },
        Tier { name: "extra-over-delete", balance: 0, extra: true, due: delete + 1, unpaid: 0 },
        Tier { name: "zero-paid", balance: 0, extra: false, due: 0, unpaid: 0 },
    ]
}

struct Case {
    id: String,
    config: ConfigParams,
    is_masterchain: bool,
    shard_account: Cell,
    message: Cell,
}

fn address(placement: Placement, byte: u8) -> MsgAddressInt {
    let wc = if placement == Placement::Base { 0 } else { -1 };
    MsgAddressInt::with_standart(None, wc, AccountId::from([byte; 32])).unwrap()
}

fn state_init(program: &Program, peer: &MsgAddressInt) -> StateInit {
    let mut header = InternalMessageHeader::with_addresses_and_bounce(
        MsgAddressInt::default(),
        peer.clone(),
        CurrencyCollection::with_coins(program.out_value),
        true,
    );
    // The action phase fills in the source address.
    header.src = MsgAddressIntOrNone::None;
    let out = Message::with_int_header(header).serialize().unwrap();
    let mut data = BuilderData::new();
    data.checked_append_reference(out).unwrap();
    let mut init = StateInit::default();
    init.set_code(rtos_assembler::compile_code_to_cell(program.source).unwrap());
    init.set_data(data.into_cell().unwrap());
    init
}

fn balance(tier: &Tier) -> CurrencyCollection {
    let mut balance = CurrencyCollection::with_coins(tier.balance);
    if tier.extra {
        balance.set_other(7, 1_000).unwrap();
    }
    balance
}

fn account(
    state: State,
    tier: &Tier,
    addr: &MsgAddressInt,
    init: &StateInit,
    threshold: u32,
) -> Account {
    let last_paid = NOW - tier.unpaid;
    let due = (tier.due != 0).then(|| tier.due.into());
    let mut account = match state {
        State::None => return Account::default(),
        State::Uninit => Account::uninit(addr.clone(), balance(tier), 1_000, last_paid),
        State::Active => {
            Account::active(addr.clone(), balance(tier), 1_000, last_paid, init.clone(), threshold)
                .unwrap()
        }
        State::Frozen => Account::frozen(
            addr.clone(),
            balance(tier),
            1_000,
            last_paid,
            due.clone(),
            init.hash().unwrap(),
        ),
    };
    account.set_due_payment(due);
    account
}

fn inbound_message(inbound: &Inbound, dst: &MsgAddressInt, init: &StateInit) -> Cell {
    let mut message = if inbound.external {
        Message::with_ext_in_header(ExternalInboundMessageHeader {
            dst: dst.clone(),
            ..Default::default()
        })
    } else {
        let src = MsgAddressInt::with_standart(
            None,
            dst.workchain_id() as i8,
            AccountId::from([0x21; 32]),
        )
        .unwrap();
        let mut header = InternalMessageHeader::with_addresses_and_bounce(
            src,
            dst.clone(),
            CurrencyCollection::with_coins(inbound.value),
            inbound.bounce,
        );
        header.bounced = inbound.bounced;
        header.created_lt = 1_000_000;
        header.created_at = NOW - 10;
        Message::with_int_header(header)
    };
    let mut body = BuilderData::new();
    body.append_u32(0x5eed_0001).unwrap();
    message.set_body(SliceData::load_builder(body).unwrap());
    if inbound.init {
        message.set_state_init(init.clone());
    }
    message.serialize().unwrap()
}

fn with_version(config: &ConfigParams, version: u32) -> ConfigParams {
    let mut config = config.clone();
    let mut global_version = config.get_global_version().unwrap();
    global_version.version = version;
    config.set_config(ConfigParamEnum::ConfigParam8(ConfigParam8 { global_version })).unwrap();
    config
}

fn with_special(config: &ConfigParams, addr: &MsgAddressInt) -> ConfigParams {
    let mut config = config.clone();
    let mut p31 = match config.config(31).unwrap() {
        Some(ConfigParamEnum::ConfigParam31(p31)) => p31,
        _ => ConfigParam31::default(),
    };
    p31.add_address(addr.address().clone());
    config.set_config(ConfigParamEnum::ConfigParam31(p31)).unwrap();
    config
}

/// Out-of-gas cases burn the whole gas limit; special accounts always get the
/// special limit. They are sampled on the tiers that bound the gas purchase.
fn runs_out_of_gas(placement: Placement, tier: &Tier, inbound: &Inbound) -> bool {
    match placement {
        Placement::Special => {
            matches!(tier.name, "rich-paid" | "-")
                && matches!(inbound.name, "int-nb-large" | "int-b-init" | "ext")
        }
        _ => {
            matches!(tier.name, "rich-paid" | "one-short" | "low-under-freeze" | "zero-paid" | "-")
        }
    }
}

fn cases(versions: &[u32]) -> Vec<Case> {
    let target = target_config();
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for &version in versions {
        let versioned = with_version(&target, version);
        for (placement, pname) in [
            (Placement::Base, "base"),
            (Placement::Master, "master"),
            (Placement::Special, "special"),
        ] {
            let masterchain = placement != Placement::Base;
            let threshold =
                versioned.size_limits_config().unwrap().acc_state_cells_for_storage_dict;
            let peer = address(placement, 0x33);
            for (state, sname) in [
                (State::None, "none"),
                (State::Uninit, "uninit"),
                (State::Active, "active"),
                (State::Frozen, "frozen"),
            ] {
                let tiers = match state {
                    State::None => {
                        vec![Tier { name: "-", balance: 0, extra: false, due: 0, unpaid: 0 }]
                    }
                    _ => tiers(&versioned, masterchain),
                };
                for tier in &tiers {
                    for inbound in &INBOUNDS {
                        let code_runs = state == State::Active || inbound.init;
                        let programs: Vec<Option<&Program>> = if code_runs {
                            PROGRAMS.iter().map(Some).collect()
                        } else {
                            vec![None]
                        };
                        for program in programs {
                            if program.is_some_and(|p| p.name == "oog")
                                && !runs_out_of_gas(placement, tier, inbound)
                            {
                                continue;
                            }
                            // Without code the program only names the state init hash of
                            // frozen and uninit accounts; the first program stands in.
                            let init = state_init(program.unwrap_or(&PROGRAMS[0]), &peer);
                            let addr = match state {
                                State::None | State::Uninit => {
                                    let wc = if masterchain { -1 } else { 0 };
                                    MsgAddressInt::with_standart(
                                        None,
                                        wc,
                                        AccountId::from(init.hash().unwrap()),
                                    )
                                    .unwrap()
                                }
                                _ => address(placement, 0x5a),
                            };
                            let config = if placement == Placement::Special {
                                with_special(&versioned, &addr)
                            } else {
                                versioned.clone()
                            };
                            let id = format!(
                                "v{version}/{pname}/{sname}/{}/{}/{}",
                                tier.name,
                                inbound.name,
                                program.map_or("-", |p| p.name)
                            );
                            assert!(seen.insert(id.clone()), "duplicate case {id}");
                            let acc = account(state, tier, &addr, &init, threshold);
                            let shard = ShardAccount::with_params(&acc, UInt256::default(), 0)
                                .unwrap()
                                .serialize()
                                .unwrap();
                            out.push(Case {
                                id,
                                config,
                                is_masterchain: masterchain,
                                shard_account: shard,
                                message: inbound_message(inbound, &addr, &init),
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

fn digest(case: &Case) -> String {
    let text = format!(
        "{:x}|{:x}|{:x}|{NOW}|{LT}|{SEED}",
        case.config.root().unwrap().repr_hash(),
        case.shard_account.repr_hash(),
        case.message.repr_hash()
    );
    sha256_digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

enum Outcome {
    Accepted { transaction: rtos_block::Transaction, cell: Cell, account_hash: UInt256 },
    Rejected(i32),
    Error,
}

impl Outcome {
    fn effects(&self) -> String {
        match self {
            Outcome::Accepted { cell, account_hash, .. } => {
                format!("accepted\t{:X}\t{account_hash:X}", cell.repr_hash())
            }
            Outcome::Rejected(code) => format!("rejected\t{code}\t-"),
            Outcome::Error => "error\t-\t-".to_string(),
        }
    }
}

/// The node's execution path for a context of the native transaction harness.
fn execute(case: &Case) -> Outcome {
    let config = BlockchainConfig::with_params_for_shard(
        case.config.capabilities(),
        case.config.global_version(),
        case.config.clone(),
        case.is_masterchain,
    )
    .unwrap();
    let version = config.block_version();
    let threshold = config.size_limits_config().acc_state_cells_for_storage_dict;
    let params = ExecuteParams {
        block_unixtime: NOW,
        block_lt: LT - LT % LT_ALIGN,
        last_tr_lt: LT,
        seed_block: SEED.parse().unwrap(),
        ..Default::default()
    };
    let mut shard = ShardAccount::construct_from_cell(case.shard_account.clone()).unwrap();
    let old_hash = shard.account_hash();
    let mut account = shard.read_account().unwrap();
    let mut tx = match OrdinaryTransactionExecutor::new(config).execute_with_params(
        Some(case.message.clone()),
        &mut account,
        params,
    ) {
        Ok(tx) => tx,
        Err(err) => {
            return match err
                .downcast_ref::<ExecutorError>()
                .and_then(ExecutorError::external_rejection_code)
            {
                Some(code) => Outcome::Rejected(code),
                None => Outcome::Error,
            }
        }
    };
    account.finalize_storage_stat(version, threshold).unwrap();
    tx.set_prev_trans_hash(shard.last_trans_hash().clone());
    tx.set_prev_trans_lt(shard.last_trans_lt());
    shard.write_account(&account).unwrap();
    tx.write_state_update(&HashUpdate::with_hashes(old_hash, shard.account_hash())).unwrap();
    let cell = tx.serialize().unwrap();
    Outcome::Accepted { transaction: tx, cell, account_hash: shard.account_hash() }
}

/// Phase results of one transaction, as categories for the coverage table.
fn categories(outcome: &Outcome) -> Vec<String> {
    let Outcome::Accepted { transaction, .. } = outcome else {
        return vec![match outcome {
            Outcome::Rejected(_) => "outcome:rejected".into(),
            _ => "outcome:error".into(),
        }];
    };
    let TransactionDescr::Ordinary(d) = transaction.read_description().unwrap() else {
        return vec!["outcome:not-ordinary".into()];
    };
    let mut out = vec![format!("credit-first:{}", d.credit_first)];
    match &d.storage_ph {
        None => out.push("storage:none".into()),
        Some(s) => {
            out.push(format!("storage:{:?}", s.status_change));
            out.push(format!("storage-due:{}", s.storage_fees_due.is_some()));
        }
    }
    out.push(format!("credit:{}", d.credit_ph.is_some()));
    match &d.compute_ph {
        TrComputePhase::Skipped(s) => out.push(format!("compute:skip:{:?}", s.reason)),
        TrComputePhase::Vm(vm) => {
            out.push(format!("compute:vm:{}:{}", vm.success, vm.exit_code));
        }
    }
    match &d.action {
        None => out.push("action:none".into()),
        Some(a) => {
            out.push(format!("action:{}:{}:{}", a.success, a.no_funds, a.result_code));
            if a.status_change != AccStatusChange::Unchanged {
                out.push(format!("action-status:{:?}", a.status_change));
            }
        }
    }
    out.push(match &d.bounce {
        None => "bounce:none".into(),
        Some(TrBouncePhase::Negfunds) => "bounce:negfunds".into(),
        Some(TrBouncePhase::Nofunds(_)) => "bounce:nofunds".into(),
        Some(TrBouncePhase::Ok(_)) => "bounce:ok".into(),
    });
    out.push(format!("aborted:{}", d.aborted));
    out.push(format!("destroyed:{}", d.destroyed));
    out.push(format!("end-status:{:?}", transaction.end_status));
    out
}

#[test]
fn phase_combinations_match_the_native_reference() {
    let export = std::env::var("RTOS_PHASE_MATRIX_EXPORT").ok();
    // Versions 0-15 are executed by the native node only. An export may name
    // them (RTOS_PHASE_MATRIX_VERSIONS=0,1,2,3) to record the native effects
    // next to this executor's (RTOS_PHASE_MATRIX_RUST_EFFECTS); the comparison
    // below always runs versions 16 and 17.
    let versions: Vec<u32> = match (&export, std::env::var("RTOS_PHASE_MATRIX_VERSIONS")) {
        (Some(_), Ok(list)) => list.split(',').map(|v| v.trim().parse().unwrap()).collect(),
        _ => vec![16, 17],
    };
    let cases = cases(&versions);
    if let Some(path) = &export {
        if let Ok(rust_path) = std::env::var("RTOS_PHASE_MATRIX_RUST_EFFECTS") {
            let text: String = cases
                .iter()
                .map(|case| format!("{}\t{}\t{}\n", case.id, digest(case), execute(case).effects()))
                .collect();
            std::fs::write(rust_path, text).unwrap();
        }
        let mut text = String::new();
        for case in &cases {
            let context = serde_json::json!({
                "config": b64(case.config.root().unwrap()),
                "shard_account": b64(&case.shard_account),
                "message": b64(&case.message),
                "now": NOW,
                "lt": LT,
                "rand_seed": SEED,
            });
            let row =
                serde_json::json!({"id": case.id, "digest": digest(case), "context": context});
            text.push_str(&serde_json::to_string(&row).unwrap());
            text.push('\n');
        }
        std::fs::write(path, text).unwrap();
        return;
    }
    let parse = |text: &'static str| -> BTreeMap<&'static str, (&'static str, String)> {
        text.lines()
            .map(|line| {
                let mut fields = line.splitn(3, '\t');
                let id = fields.next().unwrap();
                let digest = fields.next().unwrap();
                (id, (digest, fields.next().unwrap().to_string()))
            })
            .collect()
    };
    let mut fixture = parse(FIXTURE);
    assert_eq!(fixture.len(), cases.len(), "fixture and case count differ");
    let node_path = parse(NODE_PATH);
    assert!(!node_path.is_empty());
    for (id, (digest, effects)) in node_path {
        let (emulator_digest, emulator_effects) = &fixture[id];
        assert!(id.contains("/special/none/"), "{id}: unexpected node path difference");
        assert_eq!(digest, *emulator_digest, "{id}");
        assert_ne!(effects, *emulator_effects, "{id}: node path row equals the emulator");
        fixture.insert(id, (digest, effects));
    }
    let mut coverage: BTreeMap<String, usize> = BTreeMap::new();
    let mut mismatches = Vec::new();
    for case in &cases {
        let (expected_digest, expected) =
            fixture.get(case.id.as_str()).unwrap_or_else(|| panic!("{}: not in fixture", case.id));
        assert_eq!(*expected_digest, digest(case), "{}: context changed", case.id);
        let outcome = execute(case);
        if outcome.effects() != *expected {
            mismatches.push(format!("{}: rust {} native {expected}", case.id, outcome.effects()));
        }
        for category in categories(&outcome) {
            *coverage.entry(category).or_default() += 1;
        }
    }
    if let Ok(path) = std::env::var("RTOS_PHASE_MATRIX_COVERAGE") {
        let text: String = coverage.iter().map(|(k, v)| format!("{k}\t{v}\n")).collect();
        std::fs::write(path, text).unwrap();
    }
    // The phase rules do not change between versions 16 and 17: version 17
    // changes VM instructions and consensus, not credit, storage, compute,
    // action or bounce. Both versions have the same effects on every case.
    for (id, (_, effects)) in &fixture {
        if let Some(rest) = id.strip_prefix("v16/") {
            assert_eq!(&fixture[format!("v17/{rest}").as_str()].1, effects, "{id}");
        }
    }
    assert!(mismatches.is_empty(), "{} mismatches:\n{}", mismatches.len(), mismatches.join("\n"));
    // Every phase branch this matrix is meant to reach is reached.
    for required in [
        "outcome:rejected",
        "outcome:error",
        "credit:false",
        "compute:vm:true:0",
        "compute:vm:false:-14",
        "action:true:false:0",
        "action:false:true:37",
        "credit-first:true",
        "credit-first:false",
        "storage:Unchanged",
        "storage:Frozen",
        "storage:Deleted",
        "storage-due:true",
        "compute:skip:NoState",
        "compute:skip:BadState",
        "compute:skip:NoGas",
        "action:none",
        "action-status:Deleted",
        "bounce:none",
        "bounce:nofunds",
        "bounce:ok",
        "aborted:true",
        "aborted:false",
        "destroyed:true",
        "end-status:AccStateFrozen",
        "end-status:AccStateUninit",
        "end-status:AccStateActive",
        "end-status:AccStateNonexist",
    ] {
        assert!(coverage.contains_key(required), "matrix never reaches {required}: {coverage:#?}");
    }
}
