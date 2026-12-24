// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
use crate::{BlockchainConfig, ExecuteParams, OrdinaryTransactionExecutor, TransactionExecutor};
use rtos_block::{
    Account, BuilderData, Cell, ConfigParam31, ConfigParam8, ConfigParamEnum, CurrencyCollection,
    GetRepresentationHash, HashUpdate, IBitstring, InternalMessageHeader, MerkleProof, Message,
    MsgAddressInt, OutAction, OutActions, Serializable, SliceData, StateInit, TransactionDescr,
    ACTION_SEND_MSG,
};
mod common;
use common::create_config;

fn boc(c: Cell) -> String {
    rtos_block::write_boc(&c).unwrap().iter().map(|b| format!("{b:02x}")).collect()
}
fn config(version: u32, special: bool, address: &MsgAddressInt) -> BlockchainConfig {
    let mut raw = create_config("real_boc/config.boc").unwrap();
    let mut p8 = ConfigParam8 { global_version: raw.get_global_version().unwrap() };
    p8.global_version.version = version;
    raw.set_config(ConfigParamEnum::ConfigParam8(p8)).unwrap();
    if special {
        let mut p31 = ConfigParam31::default();
        p31.add_address(address.address().clone());
        raw.set_config(ConfigParamEnum::ConfigParam31(p31)).unwrap();
    }
    BlockchainConfig::with_config(raw).unwrap()
}
fn message(address: MsgAddressInt, bounce: bool) -> Message {
    let mut header = InternalMessageHeader::with_addresses(
        MsgAddressInt::with_standart(None, 0, [0x11; 32].into()).unwrap(),
        address,
        CurrencyCollection::with_coins(1_000_000_000u64),
    );
    header.bounce = bounce;
    header.created_lt = 1000;
    Message::with_int_header(header)
}
fn run(
    name: &str,
    config: BlockchainConfig,
    mut account: Account,
    msg: Message,
    special: bool,
    rows: &mut Vec<String>,
) -> (rtos_block::Transaction, Account) {
    let address = msg.dst().unwrap();
    let input = format!(
        "{name}\t200\t2000000001\t{}\t{}\t{}\t-\t{}\t{}\t{}",
        boc(config.raw_config().serialize().unwrap()),
        boc(account.serialize().unwrap()),
        boc(msg.serialize().unwrap()),
        u8::from(special),
        address.workchain_id(),
        hex_bytes(address.address().get_bytestring(0).as_ref())
    );
    let old = account.hash().unwrap();
    let dict_threshold = config.size_limits_config().acc_state_cells_for_storage_dict;
    let params = ExecuteParams {
        block_unixtime: 200,
        block_lt: 2_000_000_000,
        last_tr_lt: 2_000_000_001,
        ..Default::default()
    };
    let mut tx = match OrdinaryTransactionExecutor::new(config).execute_with_params(
        Some(msg.serialize().unwrap()),
        &mut account,
        params,
    ) {
        Ok(tx) => tx,
        Err(err) => {
            if std::env::var_os("RTOS_STATE_LIMIT_EXPORT").is_none() {
                panic!("{name}: {err}");
            }
            rows.push(format!("{input}\tERROR\tERROR"));
            return (rtos_block::Transaction::default(), account);
        }
    };
    // The node caller finalizes storage statistics before committing the account hash.
    let changed = account.precalc_storage_stat().unwrap().is_some_and(|stat| stat.is_changed());
    let needs_dict = account.get_addr().is_some_and(|a| !a.is_masterchain())
        && account.dict_hash().is_none()
        && account.storage_info().is_some_and(|s| s.used().cells() >= dict_threshold as u64);
    if changed || needs_dict {
        account.calc_storage_stat_dict(dict_threshold).unwrap();
    }
    tx.write_state_update(&HashUpdate::with_hashes(old, account.hash().unwrap())).unwrap();
    let th = format!("{:x}", tx.hash().unwrap());
    let ah = format!("{:x}", account.hash().unwrap());
    if std::env::var_os("RTOS_STATE_LIMIT_EXPORT").is_none() {
        let expected = include_str!("data/state-limits.tsv")
            .lines()
            .map(|l| l.split('\t').collect::<Vec<_>>())
            .find(|f| f[0] == name)
            .expect("frozen transaction");
        assert_eq!(th, expected[1], "{name} transaction");
        assert_eq!(ah, expected[2], "{name} account");
    }
    rows.push(format!("{input}\t{th}\t{ah}"));
    (tx, account)
}
fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn state_limit_complete_transactions() {
    let mut rows = Vec::new();
    let code =
        rtos_assembler::compile_code_to_cell("DROP LDREF LDREF ENDS POPROOT POPCTR c5").unwrap();
    let mut big = Cell::default();
    for i in 0..5 {
        let mut b = BuilderData::new();
        b.append_u8(i).unwrap();
        b.checked_append_reference(big).unwrap();
        big = b.into_cell().unwrap();
    }
    for version in [11, 12, 13, 14, 15, 19] {
        for kind in ["base", "master", "master-low", "special"] {
            for change in [
                "none",
                "data",
                "code",
                "library",
                "library-public",
                "unchanged-public",
                "data-with-public",
            ] {
                for failure in [false, true] {
                    for send_label in ["false", "true", "delete"] {
                        let send = send_label != "false";
                        if send_label == "delete"
                            && (!matches!(version, 14 | 15)
                                || kind != "base"
                                || !matches!(change, "data" | "code"))
                        {
                            continue;
                        }
                        for limit in [1u32, 2, 7, 100] {
                            let name = format!("state-v{version}-{kind}-{change}-fail{failure}-send{send_label}-limit{limit}");
                            let special = kind == "special";
                            let address = MsgAddressInt::with_standart(
                                None,
                                if kind == "base" { 0 } else { -1 },
                                [0x5a; 32].into(),
                            )
                            .unwrap();
                            let base = config(version, special, &address);
                            let mut raw = base.raw_config().clone();
                            let mut limits = raw.size_limits_config().unwrap();
                            limits.max_acc_state_cells = limit;
                            limits.max_mc_acc_state_cells = 100;
                            if kind == "master-low" {
                                limits.max_acc_state_cells = 100;
                                limits.max_mc_acc_state_cells = limit;
                            }
                            if change.contains("public") {
                                limits.max_acc_public_libraries = 0;
                            }
                            raw.set_config(ConfigParamEnum::ConfigParam43(limits)).unwrap();
                            let cfg = BlockchainConfig::with_config(raw).unwrap();
                            let mut init = StateInit::default();
                            init.set_code(code.clone());
                            init.set_data(Cell::default());
                            if change == "unchanged-public" || change == "data-with-public" {
                                init.set_library_code(big.clone(), true).unwrap();
                            }
                            let account = Account::active(
                                address.clone(),
                                CurrencyCollection::with_coins(10_000_000_000u64),
                                0,
                                if special { 0 } else { 100 },
                                init,
                                cfg.size_limits_config().acc_state_cells_for_storage_dict,
                            )
                            .unwrap();
                            let mut actions = OutActions::new();
                            if send {
                                let dst = MsgAddressInt::with_standart(None, 0, [0x33; 32].into())
                                    .unwrap();
                                let mut out = Message::with_int_header(
                                    InternalMessageHeader::with_addresses(
                                        address.clone(),
                                        dst,
                                        CurrencyCollection::with_coins(100_000_000u64),
                                    ),
                                );
                                let mut body = BuilderData::new();
                                body.checked_append_reference(big.clone()).unwrap();
                                out.set_body(SliceData::load_builder(body).unwrap());
                                actions.push_back(OutAction::new_send(
                                    if send_label == "delete" { 160 } else { 0 },
                                    out,
                                ));
                            }
                            if change == "code" {
                                actions.push_back(OutAction::new_set(big.clone()));
                            }
                            if change.starts_with("library") {
                                actions.push_back(OutAction::new_change_library(
                                    if change == "library-public" { 5 } else { 3 },
                                    Some(big.clone()),
                                    None,
                                ));
                            }
                            if failure {
                                actions.push_back(OutAction::new_reserve(
                                    0,
                                    CurrencyCollection::with_coins(1_000_000_000_000u64),
                                ));
                            }
                            let mut body = BuilderData::new();
                            body.checked_append_reference(actions.serialize().unwrap()).unwrap();
                            body.checked_append_reference(if change.starts_with("data") {
                                big.clone()
                            } else {
                                Cell::default()
                            })
                            .unwrap();
                            let mut msg = message(address, true);
                            msg.set_body(SliceData::load_builder(body).unwrap());
                            let mut inspected_state = account.clone();
                            if !failure {
                                if change.starts_with("data") {
                                    inspected_state.set_data(big.clone());
                                }
                                if change == "code" {
                                    inspected_state.set_code(big.clone());
                                }
                            }
                            if change.starts_with("library")
                                && (version < 15 || (special && change == "library-public"))
                            {
                                let mut libraries = StateInit::default();
                                libraries
                                    .set_library_code(big.clone(), change == "library-public")
                                    .unwrap();
                                *inspected_state.library_mut().unwrap() =
                                    libraries.libraries().clone();
                            }
                            let old_roots = account.storage_roots();
                            let (tx, final_account) =
                                run(&name, cfg, account, msg, special, &mut rows);
                            if let Ok(rtos_block::TransactionDescr::Ordinary(desc)) =
                                tx.read_description()
                            {
                                if let Some(action) = desc.action {
                                    assert_eq!(
                                        tx.account_updates(),
                                        inspected_state.storage_roots().as_slice(),
                                        "{name}: roots inspected by state-size validation"
                                    );
                                    if action.result_code == 50 {
                                        assert_eq!(
                                            final_account.storage_roots(),
                                            old_roots,
                                            "{name}: state rollback"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    frozen_library_cases(&code, &mut rows);
    merkle_cases(&code, &mut rows);
    public_library_cases(&code, &mut rows);
    root_role_cases(&code, &mut rows);
    assert_eq!(rows.len(), 2802);
    if let Some(path) = std::env::var_os("RTOS_STATE_LIMIT_EXPORT") {
        std::fs::write(path, rows.join("\n") + "\n").unwrap();
    }
}

fn merkle_cases(code: &Cell, rows: &mut Vec<String>) {
    for version in [14, 15, 19] {
        for depth in [1, 2, 3] {
            let mut tree = Cell::default();
            for _ in 0..depth {
                tree =
                    rtos_block::MerkleProof::create(&tree, |_| true).unwrap().serialize().unwrap();
            }
            for change_code in [false, true] {
                for failure in [false, true] {
                    let name =
                        format!("merkle-v{version}-depth{depth}-code{change_code}-fail{failure}");
                    let address = MsgAddressInt::with_standart(None, 0, [0x5b; 32].into()).unwrap();
                    let cfg = config(version, false, &address);
                    let mut init = StateInit::default();
                    init.set_code(code.clone());
                    init.set_data(Cell::default());
                    let account = Account::active(
                        address.clone(),
                        CurrencyCollection::with_coins(10_000_000_000u64),
                        0,
                        100,
                        init,
                        cfg.size_limits_config().acc_state_cells_for_storage_dict,
                    )
                    .unwrap();
                    let old_roots = account.storage_roots();
                    let mut candidate = account.clone();
                    let mut actions = OutActions::new();
                    if change_code {
                        actions.push_back(OutAction::new_set(tree.clone()));
                        if !failure {
                            candidate.set_code(tree.clone());
                        }
                    } else if !failure {
                        candidate.set_data(tree.clone());
                    }
                    if failure {
                        actions.push_back(OutAction::new_reserve(
                            0,
                            CurrencyCollection::with_coins(1_000_000_000_000u64),
                        ));
                    }
                    let mut body = BuilderData::new();
                    body.checked_append_reference(actions.serialize().unwrap()).unwrap();
                    body.checked_append_reference(if change_code {
                        Cell::default()
                    } else {
                        tree.clone()
                    })
                    .unwrap();
                    let mut msg = message(address, true);
                    msg.set_body(SliceData::load_builder(body).unwrap());
                    let (tx, final_account) = run(&name, cfg, account, msg, false, rows);
                    if let Ok(rtos_block::TransactionDescr::Ordinary(desc)) = tx.read_description()
                    {
                        if let Some(action) = desc.action {
                            assert_eq!(
                                tx.account_updates(),
                                candidate.storage_roots().as_slice(),
                                "{name}: inspected roots"
                            );
                            if action.result_code == 50 {
                                assert_eq!(
                                    final_account.storage_roots(),
                                    old_roots,
                                    "{name}: rollback"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

fn public_library_cases(code: &Cell, rows: &mut Vec<String>) {
    for (version, special) in [(14, false), (15, true)] {
        for cap in [0, 1, 2] {
            for count in [1, 2] {
                for failure in [false, true] {
                    let name = format!(
                        "public-v{version}-special{special}-cap{cap}-count{count}-fail{failure}"
                    );
                    let address =
                        MsgAddressInt::with_standart(None, -1, [0x5b; 32].into()).unwrap();
                    let base = config(version, special, &address);
                    let mut raw = base.raw_config().clone();
                    let mut limits = raw.size_limits_config().unwrap();
                    limits.max_acc_public_libraries = cap;
                    raw.set_config(ConfigParamEnum::ConfigParam43(limits)).unwrap();
                    let cfg = BlockchainConfig::with_config(raw).unwrap();
                    let mut init = StateInit::default();
                    init.set_code(code.clone());
                    init.set_data(Cell::default());
                    let account = Account::active(
                        address.clone(),
                        CurrencyCollection::with_coins(10_000_000_000u64),
                        0,
                        if special { 0 } else { 100 },
                        init,
                        cfg.size_limits_config().acc_state_cells_for_storage_dict,
                    )
                    .unwrap();
                    let old_roots = account.storage_roots();
                    let mut candidate = account.clone();
                    let mut libraries = StateInit::default();
                    let mut actions = OutActions::new();
                    for i in 0..count {
                        let cell =
                            BuilderData::with_raw(vec![i as u8], 8).unwrap().into_cell().unwrap();
                        libraries.set_library_code(cell.clone(), true).unwrap();
                        actions.push_back(OutAction::new_change_library(5, Some(cell), None));
                    }
                    *candidate.library_mut().unwrap() = libraries.libraries().clone();
                    if failure {
                        actions.push_back(OutAction::new_reserve(
                            0,
                            CurrencyCollection::with_coins(1_000_000_000_000u64),
                        ));
                    }
                    let mut body = BuilderData::new();
                    body.checked_append_reference(actions.serialize().unwrap()).unwrap();
                    body.checked_append_reference(Cell::default()).unwrap();
                    let mut msg = message(address, true);
                    msg.set_body(SliceData::load_builder(body).unwrap());
                    let (tx, final_account) = run(&name, cfg, account, msg, special, rows);
                    if let Ok(rtos_block::TransactionDescr::Ordinary(desc)) = tx.read_description()
                    {
                        if let Some(action) = desc.action {
                            assert_eq!(
                                tx.account_updates(),
                                candidate.storage_roots().as_slice(),
                                "{name}: inspected roots"
                            );
                            if action.result_code == 50 {
                                assert_eq!(
                                    final_account.storage_roots(),
                                    old_roots,
                                    "{name}: rollback"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

fn frozen_library_cases(code: &Cell, rows: &mut Vec<String>) {
    for version in [14, 15, 19] {
        for public in [false, true] {
            for cap in [0, 1, 2] {
                let name = format!("frozen-v{version}-public{public}-cap{cap}");
                let address = MsgAddressInt::with_standart(None, -1, [0x5c; 32].into()).unwrap();
                let base = config(version, false, &address);
                let mut raw = base.raw_config().clone();
                let mut limits = raw.size_limits_config().unwrap();
                limits.max_acc_public_libraries = cap;
                raw.set_config(ConfigParamEnum::ConfigParam43(limits)).unwrap();
                let cfg = BlockchainConfig::with_config(raw).unwrap();
                let mut init = StateInit::default();
                init.set_code(code.clone());
                init.set_data(Cell::default());
                init.set_library_code(Cell::default(), public).unwrap();
                let account = Account::frozen(
                    address.clone(),
                    CurrencyCollection::with_coins(10_000_000_000u64),
                    0,
                    100,
                    None,
                    init.hash().unwrap(),
                );
                let mut body = BuilderData::new();
                body.checked_append_reference(OutActions::new().serialize().unwrap()).unwrap();
                body.checked_append_reference(Cell::default()).unwrap();
                let mut msg = message(address, true);
                msg.set_state_init(init);
                msg.set_body(SliceData::load_builder(body).unwrap());
                run(&name, cfg, account, msg, false, rows);
            }
        }
    }
}

fn root_role_cases(code: &Cell, rows: &mut Vec<String>) {
    for wc in [0, -1] {
        for limit in [1, 100] {
            let name = format!("root-role-wc{wc}-limit{limit}");
            let address = MsgAddressInt::with_standart(None, wc, [0x5d; 32].into()).unwrap();
            let base = config(14, false, &address);
            let mut raw = base.raw_config().clone();
            let mut limits = raw.size_limits_config().unwrap();
            limits.max_acc_state_cells = limit;
            limits.max_mc_acc_state_cells = limit;
            raw.set_config(ConfigParamEnum::ConfigParam43(limits)).unwrap();
            let cfg = BlockchainConfig::with_config(raw).unwrap();
            let library = Cell::default();
            let mut init = StateInit::default();
            init.set_code(code.clone());
            init.set_library_code(library.clone(), true).unwrap();
            let library_root = init.libraries().root().cloned().unwrap();
            let account = Account::active(
                address.clone(),
                CurrencyCollection::with_coins(10_000_000_000u64),
                0,
                100,
                init,
                cfg.size_limits_config().acc_state_cells_for_storage_dict,
            )
            .unwrap();
            let mut candidate = account.clone();
            candidate.set_data(library_root.clone());
            *candidate.library_mut().unwrap() = StateInit::default().libraries().clone();
            assert_eq!(candidate.storage_roots(), account.storage_roots());
            assert_ne!(candidate.data(), account.data());
            let mut actions = OutActions::new();
            actions.push_back(OutAction::new_change_library(
                0,
                None,
                Some(library.repr_hash().clone()),
            ));
            let mut body = BuilderData::new();
            body.checked_append_reference(actions.serialize().unwrap()).unwrap();
            body.checked_append_reference(library_root).unwrap();
            let mut msg = message(address, true);
            msg.set_body(SliceData::load_builder(body).unwrap());
            run(&name, cfg, account, msg, false, rows);
        }
    }
}

#[test]
fn root_role_changes_are_checked() {
    let code =
        rtos_assembler::compile_code_to_cell("DROP LDREF LDREF ENDS POPROOT POPCTR c5").unwrap();
    let mut rows = Vec::new();
    root_role_cases(&code, &mut rows);
    assert_eq!(rows.len(), 4);
    if let Some(path) = std::env::var_os("RTOS_STATE_LIMIT_EXPORT") {
        std::fs::write(path, rows.join("\n") + "\n").unwrap();
    }
}

/// Actions that are all skipped before any of them runs, under a state that fits
/// or not. The index of the last of them stays when the state is refused.
#[test]
fn skipped_actions_keep_their_index() {
    let code =
        rtos_assembler::compile_code_to_cell("DROP LDREF LDREF ENDS POPROOT POPCTR c5").unwrap();
    // Too deep in proofs for the state of an account.
    let mut deep = Cell::default();
    for _ in 0..3 {
        deep = MerkleProof::create(&deep, |_| true).unwrap().serialize().unwrap();
    }
    let mut rows = Vec::new();
    for count in 1..4 {
        // A send of no message, to be skipped when it fails.
        let skipped = (0..count).fold(Cell::default(), |previous, _| {
            let mut action = BuilderData::new();
            action.append_u32(ACTION_SEND_MSG).unwrap();
            action.append_u8(2).unwrap();
            action.checked_append_reference(previous).unwrap();
            action.checked_append_reference(Cell::default()).unwrap();
            action.into_cell().unwrap()
        });
        let mut last_runs = BuilderData::new();
        last_runs.checked_append_reference(skipped.clone()).unwrap();
        OutAction::new_reserve(0, CurrencyCollection::with_coins(5))
            .write_to(&mut last_runs)
            .unwrap();
        for (kind, actions, index) in [
            ("skipped", skipped, count - 1),
            ("skipped-then-reserve", last_runs.into_cell().unwrap(), count),
        ] {
            for (state, data) in [("fits", Cell::default()), ("deep", deep.clone())] {
                for bounce in [false, true] {
                    let address = MsgAddressInt::with_standart(None, 0, [0x5b; 32].into()).unwrap();
                    let cfg = config(17, false, &address);
                    let mut init = StateInit::default();
                    init.set_code(code.clone());
                    init.set_data(Cell::default());
                    let account = Account::active(
                        address.clone(),
                        CurrencyCollection::with_coins(10_000_000_000u64),
                        0,
                        100,
                        init,
                        cfg.size_limits_config().acc_state_cells_for_storage_dict,
                    )
                    .unwrap();
                    let mut body = BuilderData::new();
                    body.checked_append_reference(actions.clone()).unwrap();
                    body.checked_append_reference(data.clone()).unwrap();
                    let mut msg = message(address, bounce);
                    msg.set_body(SliceData::load_builder(body).unwrap());
                    let name = format!("{kind}-{count}-{state}-bounce{bounce}");
                    let (tx, _) = run(&name, cfg, account, msg, false, &mut rows);
                    let Ok(TransactionDescr::Ordinary(description)) = tx.read_description() else {
                        panic!("{name}: an ordinary transaction");
                    };
                    let phase = description.action.unwrap();
                    assert_eq!(phase.skipped_actions, count, "{name}");
                    assert_eq!(phase.success, state == "fits", "{name}");
                    let expected = (state == "deep" && index > 0).then_some(i32::from(index));
                    assert_eq!(phase.result_arg, expected, "{name}");
                }
            }
        }
    }
    assert_eq!(rows.len(), 24);
    if let Some(path) = std::env::var_os("RTOS_STATE_LIMIT_EXPORT") {
        std::fs::write(path, rows.join("\n") + "\n").unwrap();
    }
}

/// How a list is read decides what the transaction tells of it: where the reading
/// stops, and whether the actions before a refused one have run.
#[test]
fn action_lists_are_read_as_far_as_the_reference() {
    const LONG_ADDRESS: &str = "long-address-";
    let code = rtos_assembler::compile_code_to_cell("DROP LDREF ENDS POPCTR c5").unwrap();
    let cell = |bits: &[(u64, usize)], refs: &[Cell]| {
        let mut b = BuilderData::new();
        for (value, len) in bits {
            b.append_bits(*value as usize, *len).unwrap();
        }
        for r in refs {
            b.checked_append_reference(r.clone()).unwrap();
        }
        b
    };
    let known = |action: OutAction| {
        let mut b = BuilderData::new();
        action.write_to(&mut b).unwrap();
        b
    };
    // code, data, library and the rest of a state are all absent
    let state = cell(&[(0, 5)], &[]).into_cell().unwrap();
    let state_and_more = cell(&[(0, 6)], &[]).into_cell().unwrap();
    let create = |tail: &[(u64, usize)], refs: &[Cell]| {
        let mut bits = vec![(u64::from(rtos_block::ACTION_CREATE_ACCOUNT), 32), (0, 8)];
        bits.extend([(0x77, 32); 8]);
        bits.extend(tail);
        cell(&bits, refs)
    };
    // An internal message of one coin with its state and body as given.
    let send = |mode: u8, tail: &[(u64, usize)], refs: &[Cell]| {
        let mut bits = vec![(0b0100, 4), (0, 2), (0b100, 3), (0, 8)];
        bits.extend([(0x66, 32); 8]);
        bits.extend([
            (4, 4),
            (1_000_000_000, 32),
            (0, 1),
            (0, 4),
            (0, 4),
            (0, 32),
            (0, 32),
            (0, 32),
        ]);
        bits.extend(tail);
        cell(
            &[(u64::from(ACTION_SEND_MSG), 32), (u64::from(mode), 8)],
            &[cell(&bits, refs).into_cell().unwrap()],
        )
    };
    let sound = create(&[(0, 4), (0, 1)], &[state.clone()]);
    let reserve =
        |coins: u64| known(OutAction::new_reserve(0, CurrencyCollection::with_coins(coins)));
    let set_code = known(OutAction::new_set(Cell::default()));
    let library = known(OutAction::new_change_library(2, Some(Cell::default()), None));
    let unknown = cell(&[(0x1234_5678, 32)], &[]);
    let too_much = {
        let mut header = InternalMessageHeader::with_addresses(
            MsgAddressInt::with_standart(None, 0, [0x5b; 32].into()).unwrap(),
            MsgAddressInt::with_standart(None, 0, [0x66; 32].into()).unwrap(),
            CurrencyCollection::with_coins(u64::MAX),
        );
        header.bounce = true;
        known(OutAction::new_send(3, Message::with_int_header(header)))
    };
    let empty = Cell::default();
    let no_reference = cell(&[(1, 8)], &[]).into_cell().unwrap();
    let special = MerkleProof::create(&empty, |_| true).unwrap().serialize().unwrap();
    let many = |n: usize| vec![reserve(1); n];
    let cases: Vec<(&str, &Cell, Vec<BuilderData>)> = vec![
        ("create", &empty, vec![sound.clone()]),
        ("create-long-value", &empty, vec![create(&[(1, 4), (0, 8), (0, 1)], &[state.clone()])]),
        (
            "create-body",
            &empty,
            vec![create(&[(1, 4), (5, 8), (1, 1)], &[state.clone(), empty.clone()])],
        ),
        ("create-no-body", &empty, vec![create(&[(0, 4), (1, 1)], &[state.clone()])]),
        ("create-no-state", &empty, vec![create(&[(0, 4), (0, 1)], &[])]),
        ("create-bad-state", &empty, vec![create(&[(0, 4), (0, 1)], &[state_and_more.clone()])]),
        ("create-special-state", &empty, vec![create(&[(0, 4), (0, 1)], &[special.clone()])]),
        ("create-and-more", &empty, vec![create(&[(0, 4), (0, 2)], &[state.clone()])]),
        ("reserve-create", &empty, vec![reserve(5), sound.clone()]),
        ("reserve-too-much-create", &empty, vec![reserve(u64::MAX), sound.clone()]),
        ("library-create", &empty, vec![library, sound.clone()]),
        ("code-create", &empty, vec![set_code, sound.clone()]),
        ("skipped-create", &empty, vec![too_much, sound.clone()]),
        ("send-create", &empty, vec![send(0, &[(0, 1), (0, 1)], &[]), sound.clone()]),
        ("create-unknown", &empty, vec![sound, unknown]),
        ("send-state", &empty, vec![send(0, &[(3, 2), (0, 1)], &[state])]),
        ("send-bad-state", &empty, vec![send(0, &[(3, 2), (0, 1)], &[state_and_more.clone()])]),
        (
            "send-bad-state-skip",
            &empty,
            vec![send(2, &[(3, 2), (0, 1)], &[state_and_more.clone()])],
        ),
        ("send-bad-state-bounce", &empty, vec![send(16, &[(3, 2), (0, 1)], &[state_and_more])]),
        ("send-body-and-more", &empty, vec![send(0, &[(0, 1), (1, 1), (0, 1)], &[empty.clone()])]),
        ("send-special-body", &empty, vec![send(0, &[(0, 1), (1, 1)], &[special.clone()])]),
        ("last-255", &empty, many(255)),
        ("last-256", &empty, many(256)),
        ("no-reference-254", &no_reference, many(254)),
        ("no-reference-255", &no_reference, many(255)),
        ("no-reference-256", &no_reference, many(256)),
        ("no-reference-300", &no_reference, many(300)),
        ("special-255", &special, many(255)),
        ("special-256", &special, many(256)),
        ("special-300", &special, many(300)),
    ];
    // Every kind of address as the source and as the destination, internal and out.
    let addresses: [(&str, Vec<(u64, usize)>); 14] = [
        ("none", vec![(0, 2)]),
        ("ext0", vec![(1, 2), (0, 9)]),
        ("ext8", vec![(1, 2), (8, 9), (7, 8)]),
        ("std", vec![(0b100, 3), (0, 8), (0, 256)]),
        ("own", vec![(0b100, 3), (0, 8), (0x5b, 256)]),
        ("std-any0", vec![(0b101, 3), (0, 5), (0, 8), (0, 256)]),
        ("std-any1", vec![(0b101, 3), (1, 5), (1, 1), (0, 8), (0, 256)]),
        ("std-any30", vec![(0b101, 3), (30, 5), (1, 30), (0, 8), (0, 256)]),
        ("std-any31", vec![(0b101, 3), (31, 5), (1, 31), (0, 8), (0, 256)]),
        ("var0", vec![(0b110, 3), (0, 9), (0, 32)]),
        ("var8", vec![(0b110, 3), (8, 9), (0, 32), (5, 8)]),
        ("var256", vec![(0b110, 3), (256, 9), (0, 32), (0, 256)]),
        ("var-any0", vec![(0b111, 3), (0, 5), (256, 9), (0, 32), (0, 256)]),
        ("var-any9", vec![(0b111, 3), (9, 5), (1, 9), (8, 9), (0, 32), (0, 8)]),
    ];
    let mut cases = cases;
    let mut names = Vec::new();
    for (name, address) in &addresses {
        for (slot, internal) in [("src", true), ("dst", true), ("src", false), ("dst", false)] {
            for mode in [0u64, 2] {
                let mut bits = if internal { vec![(0b0100, 4)] } else { vec![(3, 2)] };
                let usual = match (slot, internal) {
                    ("dst", _) => vec![(0, 2)],
                    (_, true) => vec![(0b100, 3), (0, 8), (0, 256)],
                    _ => vec![(1, 2), (8, 9), (7, 8)],
                };
                let (src, dst) = if slot == "src" { (address, &usual) } else { (&usual, address) };
                bits.extend(src);
                bits.extend(dst);
                if internal {
                    bits.extend([(4, 4), (1_000_000_000, 32), (0, 1), (0, 4), (0, 4)]);
                }
                bits.extend([(0, 32), (0, 32), (0, 32), (0, 2)]);
                let mut message = BuilderData::new();
                for (value, len) in bits {
                    if len == 256 {
                        message.append_raw(&[value as u8; 32], 256).unwrap();
                    } else {
                        message.append_bits(value as usize, len).unwrap();
                    }
                }
                let action = cell(
                    &[(u64::from(ACTION_SEND_MSG), 32), (mode, 8)],
                    &[message.into_cell().unwrap()],
                );
                let to = if internal { "" } else { "out-" };
                names.push((format!("{to}{slot}-{name}-mode{mode}"), action));
            }
        }
    }
    // The check of an action visits no more than 1024 cells: with 511 currencies there is
    // room for a state or a body in a cell of its own, but not for both.
    let mut extra = rtos_block::ExtraCurrencyCollection::default();
    let mut lists = Vec::new();
    for id in 1..=512u32 {
        extra.set(&id, &1u32.into()).unwrap();
        if id >= 511 {
            lists.push((id, extra.serialize().unwrap()));
        }
    }
    let state_cell = cell(&[(0, 5)], &[]).into_cell().unwrap();
    for (id, dictionary) in lists {
        for (form, tail, more) in [
            ("plain", vec![(0, 1), (0, 1)], vec![]),
            ("body", vec![(0, 1), (1, 1)], vec![empty.clone()]),
            ("state", vec![(3, 2), (0, 1)], vec![state_cell.clone()]),
            ("both", vec![(3, 2), (1, 1)], vec![state_cell.clone(), empty.clone()]),
        ] {
            let mut bits = vec![(0b0100, 4), (0, 2), (0b100, 3), (0, 8), (0, 256)];
            bits.extend([(0, 4)]);
            let mut message = cell(&[], &[]);
            for (value, len) in bits {
                if len == 256 {
                    message.append_raw(&[0; 32], 256).unwrap();
                } else {
                    message.append_bits(value, len).unwrap();
                }
            }
            message.append_builder(&BuilderData::from_cell(&dictionary).unwrap()).unwrap();
            message.append_raw(&[0; 13], 104).unwrap();
            message.append_builder(&cell(&tail, &more)).unwrap();
            let action =
                cell(&[(u64::from(ACTION_SEND_MSG), 32), (0, 8)], &[message.into_cell().unwrap()]);
            names.push((format!("currencies{id}-{form}"), action));
        }
    }
    // A refused source next to what is refused before or after it.
    let external = |mode: u64,
                    internal: bool,
                    coins: Vec<(u64, usize)>,
                    tail: Vec<(u64, usize)>,
                    more: Vec<Cell>| {
        let mut bits: Vec<(u64, usize)> = if internal { vec![(0b0100, 4)] } else { vec![(3, 2)] };
        bits.extend([(1, 2), (511, 9)]);
        bits.extend([(0, 32); 15]);
        bits.push((0, 31));
        if internal {
            bits.extend([(0b100, 3), (0, 8)]);
            bits.extend([(0, 32); 8]);
        } else {
            bits.push((0, 2));
        }
        bits.extend(coins);
        bits.extend([(0, 32); 3]);
        bits.extend(tail);
        cell(
            &[(u64::from(ACTION_SEND_MSG), 32), (mode, 8)],
            &[cell(&bits, &more).into_cell().unwrap()],
        )
    };
    let plain = || vec![(0u64, 4), (0, 1), (0, 4), (0, 4)];
    let no_tail = || vec![(0u64, 1), (0, 1)];
    for mode in [0, 1, 2, 16, 18, 64, 192, 4] {
        names.push((
            format!("external-mode{mode}"),
            external(mode, true, plain(), no_tail(), vec![]),
        ));
        names.push((
            format!("external-out-mode{mode}"),
            external(mode, false, vec![], no_tail(), vec![]),
        ));
    }
    let flags = vec![(0, 4), (0, 1), (1, 4), (7, 8), (0, 4)];
    names.push(("external-flags".into(), external(0, true, flags.clone(), no_tail(), vec![])));
    names.push(("external-flags-skip".into(), external(2, true, flags, no_tail(), vec![])));
    names.push(("external-body".into(), external(0, true, plain(), vec![(0, 1), (0, 32)], vec![])));
    names.push((
        "external-body-cell".into(),
        external(0, true, plain(), vec![(0, 1), (1, 1)], vec![empty.clone()]),
    ));
    let library = vec![(2, 2), (0b0000_1, 5), (0, 1)];
    names.push((
        "external-library".into(),
        external(0, true, plain(), library, vec![empty.clone()]),
    ));
    names.push((
        "external-state".into(),
        external(0, true, plain(), vec![(3, 2), (0, 1)], vec![state_cell]),
    ));
    // What is refused when it runs, in the order of the reference: coins of more bytes than
    // they need come after the mode and the state. And how a message that does not fit a
    // cell is laid out: a small state in a cell of its own stays there.
    let least = vec![(4u64, 4usize), (1_000_000_000, 32)];
    let long = vec![(5u64, 4usize), (0, 8), (1_000_000_000, 32)];
    let internal = |mode: u64,
                    external: bool,
                    coins: &[(u64, usize)],
                    currency: Option<Cell>,
                    tail: &[(u64, usize)],
                    more: &[Cell]| {
        let mut bits: Vec<(u64, usize)> = vec![(0b0100, 4)];
        bits.extend(if external { vec![(1, 2), (0, 9)] } else { vec![(0, 2)] });
        bits.extend([(0b100, 3), (0, 8)]);
        bits.extend([(0x66, 32); 8]);
        bits.extend(coins);
        bits.push((u64::from(currency.is_some()), 1));
        bits.extend([(0, 8), (0, 32), (0, 32), (0, 32)]);
        for (value, len) in tail {
            bits.push((*value, *len % 32));
            bits.extend(vec![(0, 32); *len / 32]);
        }
        let refs: Vec<Cell> = currency.into_iter().chain(more.iter().cloned()).collect();
        cell(
            &[(u64::from(ACTION_SEND_MSG), 32), (mode, 8)],
            &[cell(&bits, &refs).into_cell().unwrap()],
        )
    };
    let small = cell(&[(0, 5)], &[]).into_cell().unwrap();
    let no_library = cell(&[(1, 1)], &[]).into_cell().unwrap();
    // currency 9: 1
    let currency = cell(&[(2, 2), (32, 6), (9, 32), (1, 5), (1, 8)], &[]).into_cell().unwrap();
    for (source, external) in [("own", false), ("external", true)] {
        for (size, coins) in [("least", &least), ("long", &long)] {
            for mode in [0, 2, 6, 16, 18, 194] {
                let action = internal(mode, external, coins, None, &[(0, 2)], &[]);
                names.push((format!("coins-{source}-{size}-mode{mode}"), action));
            }
            let bad = internal(
                2,
                external,
                coins,
                None,
                &[(2, 2), (1, 5), (0, 1)],
                &[no_library.clone()],
            );
            names.push((format!("coins-{source}-{size}-library"), bad));
        }
    }
    for body in [360, 370, 380, 600] {
        for mode in [0, 1, 2] {
            let tail = [(3, 2), (0, 1), (0, body)];
            let action = internal(mode, false, &least, None, &tail, &[small.clone()]);
            names.push((format!("layout-state-cell-{body}-mode{mode}"), action));
            let tail = [(2, 2), (0b00110, 5), (0, 1), (0, body)];
            let action =
                internal(mode, false, &least, None, &tail, &[empty.clone(), empty.clone()]);
            names.push((format!("layout-state-large-{body}-mode{mode}"), action));
            let tail = [(2, 2), (0b00100, 5), (0, 1), (0, body)];
            let action = internal(mode, false, &least, None, &tail, &[empty.clone()]);
            names.push((format!("layout-state-small-{body}-mode{mode}"), action));
            let action =
                internal(mode, false, &least, Some(currency.clone()), &[(0, 2), (0, body)], &[]);
            names.push((format!("layout-shortage-{body}-mode{mode}"), action));
        }
    }
    // To an address so long that the header all but fills a cell. A small state does not
    // move, so with one the message fits in no layout.
    for (length, form, tail, more) in [
        (500u64, "state", vec![(2, 2), (0, 5), (0, 1)], vec![]),
        (505, "plain", vec![(0, 2)], vec![]),
        (505, "body", vec![(0, 2), (1, 10)], vec![]),
        (505, "state", vec![(2, 2), (0, 5), (0, 1)], vec![]),
        (505, "state-body", vec![(2, 2), (0, 5), (0, 1), (1, 10)], vec![]),
        (505, "large-state", vec![(2, 2), (0b00110, 5), (0, 1)], vec![empty.clone(); 2]),
    ] {
        for mode in [1, 3, 17] {
            let mut bits = vec![(0b0100, 4), (0, 2), (0b110, 3), (length, 9), (5, 32)];
            bits.extend(vec![(0, 32); length as usize / 32]);
            bits.push((0, length as usize % 32));
            // 2^57 coins, in 8 bytes
            bits.extend([
                (8, 4),
                (1 << 25, 32),
                (0, 32),
                (0, 1),
                (0, 8),
                (0, 32),
                (0, 32),
                (0, 32),
            ]);
            bits.extend(tail.iter().copied());
            let message = cell(&bits, &more).into_cell().unwrap();
            let action = cell(&[(u64::from(ACTION_SEND_MSG), 32), (mode, 8)], &[message]);
            names.push((format!("{LONG_ADDRESS}{length}-{form}-mode{mode}"), action));
        }
    }
    for mode in [0, 2, 16, 18] {
        let action = cell(&[(0x36e6_b809, 32), (mode, 8), (5, 4), (0, 8), (1, 32), (0, 1)], &[]);
        names.push((format!("coins-reserve-long-mode{mode}"), action));
    }
    cases.extend(names.iter().map(|(name, action)| (name.as_str(), &empty, vec![action.clone()])));
    let count = cases.len();
    let mut rows = Vec::new();
    for (kind, bottom, actions) in cases {
        let list = actions.into_iter().fold(bottom.clone(), |previous, action| {
            let mut entry = BuilderData::new();
            entry.checked_append_reference(previous).unwrap();
            entry.append_builder(&action).unwrap();
            entry.into_cell().unwrap()
        });
        for version in [10, 14, 17] {
            for bounce in [false, true] {
                let address = MsgAddressInt::with_standart(None, 0, [0x5b; 32].into()).unwrap();
                let mut cfg = config(version, false, &address);
                let mut coins = 10_000_000_000u64;
                if kind.starts_with(LONG_ADDRESS) {
                    // Workchain 5 has addresses of 64 to 1023 bits.
                    let mut raw = cfg.raw_config().clone();
                    let mut workchains = raw.workchains().unwrap();
                    let mut workchain = workchains.get(&0).unwrap().unwrap();
                    workchain.format = rtos_block::WorkchainFormat::Extended(
                        rtos_block::WorkchainFormat0::with_params(64, 1023, 1, 1).unwrap(),
                    );
                    workchains.set(&5i32, &workchain).unwrap();
                    raw.set_config(ConfigParamEnum::ConfigParam12(rtos_block::ConfigParam12 {
                        workchains,
                    }))
                    .unwrap();
                    cfg = BlockchainConfig::with_config(raw).unwrap();
                    coins = 1_000_000_000_000_000_000;
                }
                let mut init = StateInit::default();
                init.set_code(code.clone());
                init.set_data(Cell::default());
                let account = Account::active(
                    address.clone(),
                    CurrencyCollection::with_coins(coins),
                    0,
                    100,
                    init,
                    cfg.size_limits_config().acc_state_cells_for_storage_dict,
                )
                .unwrap();
                let mut body = BuilderData::new();
                body.checked_append_reference(list.clone()).unwrap();
                let mut msg = message(address, bounce);
                msg.set_body(SliceData::load_builder(body).unwrap());
                let name = format!("list-{kind}-v{version}-bounce{bounce}");
                run(&name, cfg, account, msg, false, &mut rows);
            }
        }
    }
    assert_eq!(rows.len(), count * 6);
    if let Some(path) = std::env::var_os("RTOS_STATE_LIMIT_EXPORT") {
        std::fs::write(path, rows.join("\n") + "\n").unwrap();
    }
}
