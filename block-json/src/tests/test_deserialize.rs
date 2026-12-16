/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2019-2023 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use super::*;
use crate::{serialize_config, serialize_config_param, SerializationMode};
use rtos_block::{
    write_boc, BuilderData, ConfigParam3, ConfigParam32, ConfigParam33, ConfigParam35,
    ConfigParam36, ConfigParam37, ConfigParam39, ConfigParam4, ConfigParam6, ConfigParamEnum,
    ConfigVotingSetup, IBitstring, NoncriticalParams, Number16, SigPubKey, VarUInteger32,
};

#[test]
fn auth_policy_json_preserves_full_unsigned_wire_fields() {
    for sequence in [0, i64::MAX as u64 + 1, u64::MAX] {
        let input = serde_json::json!({"p48": {
            "network": "12".repeat(32), "sequence": sequence,
            "retired": 2, "deadline": u32::MAX
        }});
        let config = parse_config_with_mandatory_params(input.as_object().unwrap(), &[48]).unwrap();
        let expected = rtos_block::AuthPolicy {
            network: UInt256::from([0x12; 32]),
            sequence,
            retired: 2,
            deadline: u32::MAX,
        };
        assert_eq!(config.config(48).unwrap(), Some(ConfigParamEnum::ConfigParam48(expected)));
        for mode in
            [SerializationMode::Standart, SerializationMode::QServer, SerializationMode::Debug]
        {
            let mut output = Map::new();
            serialize_config(&mut output, &config, mode).unwrap();
            assert!(!output.contains_key("unknown_config"));
            let parsed =
                parse_config_with_mandatory_params(output["config"].as_object().unwrap(), &[48])
                    .unwrap();
            assert_eq!(parsed.config(48).unwrap(), config.config(48).unwrap());
        }
    }
}

#[test]
fn auth_policy_json_rejects_overflow_negative_and_unknown_retirement_bits() {
    let input = serde_json::json!({"p48": {
        "network": "12".repeat(32), "sequence": "0", "retired": 0, "deadline": 0
    }});
    for (field, invalid) in [
        ("sequence", serde_json::json!(-1)),
        ("sequence", serde_json::json!("18446744073709551616")),
        ("sequence", serde_json::json!(1.5)),
        ("sequence", serde_json::json!(true)),
        ("retired", serde_json::json!(65536)),
        ("retired", serde_json::json!(1)),
        ("retired", serde_json::json!(4)),
        ("deadline", serde_json::json!(4294967296_u64)),
        ("deadline", serde_json::json!(-1)),
        ("network", serde_json::json!("not-a-network-tag")),
    ] {
        let mut bad = input.clone();
        bad["p48"][field] = invalid;
        assert!(
            parse_config_with_mandatory_params(bad.as_object().unwrap(), &[48]).is_err(),
            "{bad}"
        );
    }
    for field in ["network", "sequence", "retired", "deadline"] {
        let mut bad = input.clone();
        bad["p48"].as_object_mut().unwrap().remove(field);
        assert!(parse_config_with_mandatory_params(bad.as_object().unwrap(), &[48]).is_err());
    }
}

#[test]
fn consensus_suite_policy_and_retirement_json_roundtrip() {
    let mut config = ConfigParams::default();
    let policy = ConfigParamEnum::ConfigParam49(PqConsensusPolicy { suites: 7 });
    let retirement = ConfigParamEnum::ConfigParam50(PqConsensusRetirement {
        sequence: u64::MAX,
        suites: 1,
        acknowledged: true,
    });
    config.set_config(policy.clone()).unwrap();
    config.set_config(retirement.clone()).unwrap();
    for mode in [SerializationMode::Standart, SerializationMode::QServer, SerializationMode::Debug]
    {
        let mut output = Map::new();
        serialize_config(&mut output, &config, mode).unwrap();
        assert!(!output.contains_key("unknown_config"));
        let input = output["config"].as_object().unwrap();
        let parsed = parse_config_with_mandatory_params(input, &[49, 50]).unwrap();
        assert_eq!(parsed.config(49).unwrap(), Some(policy.clone()));
        assert_eq!(parsed.config(50).unwrap(), Some(retirement.clone()));
    }
    let single: Value =
        serde_json::from_str(&serialize_config_param(&config, 49).unwrap()).unwrap();
    assert_eq!(
        parse_config_with_mandatory_params(single.as_object().unwrap(), &[49])
            .unwrap()
            .config(49)
            .unwrap(),
        Some(policy)
    );
    let input = serde_json::json!({"p49":{"suites":7},
        "p50":{"sequence":1,"suites":1,"acknowledged":true}});
    for (parameter, field, invalid) in [
        ("p49", "suites", serde_json::json!(256)),
        ("p50", "suites", serde_json::json!(-1)),
        ("p50", "sequence", serde_json::json!(-1)),
        ("p50", "sequence", serde_json::json!("18446744073709551616")),
        ("p50", "acknowledged", serde_json::json!(1)),
    ] {
        let mut bad = input.clone();
        bad[parameter][field] = invalid;
        assert!(parse_config_with_mandatory_params(bad.as_object().unwrap(), &[49, 50]).is_err());
    }
    for (parameter, field, primary, decimal) in [
        ("p49", "suites", serde_json::json!(-1), "7"),
        ("p49", "suites", serde_json::json!(false), "7"),
        ("p50", "suites", serde_json::json!(256), "1"),
        ("p50", "sequence", serde_json::json!(1), "15"),
        ("p50", "sequence", serde_json::json!(-1), "15"),
        ("p50", "sequence", serde_json::json!("18446744073709551616"), "15"),
    ] {
        let mut bad = input.clone();
        bad[parameter][field] = primary;
        bad[parameter][format!("{field}_dec")] = decimal.into();
        assert!(
            parse_config_with_mandatory_params(bad.as_object().unwrap(), &[49, 50]).is_err(),
            "{bad}"
        );
    }
}
#[test]
fn consensus_json_companions_distinguish_sortable_and_decimal_strings() {
    let input = serde_json::json!({
        "p49": {"suites": 7},
        "p50": {"sequence": 16, "suites": 7, "acknowledged": true}
    });
    let original =
        parse_config_with_mandatory_params(input.as_object().unwrap(), &[49, 50]).unwrap();
    let mut output = Map::new();
    serialize_config(&mut output, &original, SerializationMode::Standart).unwrap();
    let mut standard = output.remove("config").unwrap();
    assert_eq!(standard["p50"]["sequence"], "110");
    assert_eq!(standard["p50"]["sequence_dec"], "16");
    standard["p50"]["sequence_dec"] = "110".into();
    assert!(parse_config_with_mandatory_params(standard.as_object().unwrap(), &[49, 50]).is_err());

    for (primary, companion, expected) in [
        (serde_json::json!("110"), None, 110),
        (serde_json::json!(110), Some("110"), 110),
        (serde_json::json!("0x6e"), Some("110"), 110),
        (serde_json::json!("110"), Some("16"), 16),
    ] {
        let mut candidate = input.clone();
        candidate["p50"]["sequence"] = primary;
        if let Some(companion) = companion {
            candidate["p50"]["sequence_dec"] = companion.into();
        }
        let config =
            parse_config_with_mandatory_params(candidate.as_object().unwrap(), &[49, 50]).unwrap();
        assert_eq!(
            config.config(50).unwrap(),
            Some(ConfigParamEnum::ConfigParam50(PqConsensusRetirement {
                sequence: expected,
                suites: 7,
                acknowledged: true,
            })),
        );
    }

    for form in [serde_json::json!("07"), serde_json::json!("0x7"), serde_json::json!(7)] {
        let mut candidate = input.clone();
        for parameter in ["p49", "p50"] {
            candidate[parameter]["suites"] = form.clone();
            candidate[parameter]["suites_dec"] = "7".into();
        }
        let config =
            parse_config_with_mandatory_params(candidate.as_object().unwrap(), &[49, 50]).unwrap();
        for id in [49, 50] {
            assert_eq!(config.config(id).unwrap(), original.config(id).unwrap());
        }
    }
}

use std::fmt::Debug;

include!("./test_common.rs");

#[test]
fn test_parse_zerostate() {
    let ethalon = std::fs::read_to_string("src/tests/data/zerostate-ethalon.json").unwrap();
    let map = serde_json::from_str::<Map<String, Value>>(&ethalon).unwrap();
    let state = parse_state(&map).unwrap();
    let json = crate::debug_state_full(state).unwrap();
    assert_json_eq(&json, &ethalon, "zerostate");
}

#[test]
fn test_parse_zerostate_p30_use_quic_survives_into_v2_boc() {
    let ethalon = std::fs::read_to_string("src/tests/data/zerostate-ethalon.json").unwrap();
    let mut map = serde_json::from_str::<Map<String, Value>>(&ethalon).unwrap();

    let master = map.get_mut("master").unwrap().as_object_mut().unwrap();
    let config = master.get_mut("config").unwrap().as_object_mut().unwrap();
    config.get_mut("p8").unwrap().as_object_mut().unwrap().insert("version".to_string(), 13.into());
    config.insert(
        "p30".to_string(),
        serde_json::json!({
            "mc": {
                "use_quic": 1,
                "slots_per_leader_window": 8,
                "target_rate_ms": 200,
                "first_block_timeout_ms": 500,
                "max_leader_window_desync": 2,
                "min_block_interval_ms": 333,
                "no_empty_blocks_on_error_timeout_ms": 22000
            },
            "shard": {
                "use_quic": 1,
                "slots_per_leader_window": 16,
                "target_rate_ms": 200,
                "first_block_timeout_ms": 500,
                "max_leader_window_desync": 2,
                "min_block_interval_ms": 444,
                "no_empty_blocks_on_error_timeout_ms": 23000
            }
        }),
    );

    let state = parse_state(&map).unwrap();
    let custom = state.read_custom().unwrap().unwrap();
    let config = custom.config();

    let ConfigParamEnum::ConfigParam30(parsed_p30) = config.config(30).unwrap().unwrap() else {
        panic!("expected ConfigParam30 in parsed zerostate");
    };

    let mc = parsed_p30.mc.as_ref().expect("expected MC simplex config");
    assert!(mc.use_quic);
    assert_eq!(mc.slots_per_leader_window, 8);
    assert_eq!(mc.noncritical_params.target_rate_ms, 200);
    assert_eq!(mc.noncritical_params.first_block_timeout_ms, 500);
    assert_eq!(mc.noncritical_params.max_leader_window_desync, 2);
    assert_eq!(mc.noncritical_params.min_block_interval_ms, 333);
    assert_eq!(mc.noncritical_params.no_empty_blocks_on_error_timeout_ms, 22_000);

    let shard = parsed_p30.shard.as_ref().expect("expected shard simplex config");
    assert!(shard.use_quic);
    assert_eq!(shard.slots_per_leader_window, 16);
    assert_eq!(shard.noncritical_params.target_rate_ms, 200);
    assert_eq!(shard.noncritical_params.first_block_timeout_ms, 500);
    assert_eq!(shard.noncritical_params.max_leader_window_desync, 2);
    assert_eq!(shard.noncritical_params.min_block_interval_ms, 444);
    assert_eq!(shard.noncritical_params.no_empty_blocks_on_error_timeout_ms, 23_000);

    let key = 30u32.write_to_bitstring().unwrap();
    let p30_slice = config.config_params.get(key).unwrap().expect("expected raw p30 cell");
    let p30_cell = p30_slice.reference(0).unwrap();
    let p30_boc = write_boc(&p30_cell).unwrap();

    let mc_v2_quic = [0x22, 0x01, 0x00, 0x00, 0x00, 0x08];
    assert!(
        p30_boc.windows(mc_v2_quic.len()).any(|window| window == mc_v2_quic),
        "serialized p30 BOC must contain MC simplex_config_v2#22 with use_quic=1"
    );

    let shard_v2_quic = [0x22, 0x01, 0x00, 0x00, 0x00, 0x10];
    assert!(
        p30_boc.windows(shard_v2_quic.len()).any(|window| window == shard_v2_quic),
        "serialized p30 BOC must contain shard simplex_config_v2#22 with use_quic=1"
    );
}

fn check_err<T: Debug>(result: Result<T>, text: &str) {
    let len = text.len();
    assert_eq!(&result.expect_err("must generate error").to_string()[0..len], text)
}

#[test]
fn test_parse_errors() {
    let json = serde_json::json!({
        "obj": {
            "a1": "12345678901234567890",
            "a2": "qwe",
            "a3": 123.4567890
        },
        "array": [
            {
                "a1": "123"
            },
            {
                "a1": 123
            }
        ],
        "str": "qwe",
        "int": "-100",
        "uint": "-100",
    });

    let map = PathMap::new(json.as_object().unwrap());
    check_err(map.get_obj("unknown"), "root must have the field `unknown`");
    check_err(map.get_vec("obj"), "root/obj must be the vector");
    let obj = map.get_obj("obj").unwrap();
    check_err(obj.get_obj("a1"), "root/obj/a1 must be the object");
    check_err(obj.get_num("a1"), "root/obj/a1 must be the integer or a string with the integer");
    check_err(obj.get_num("a2"), "root/obj/a2 must be the integer or a string with the integer");
    check_err(obj.get_num("a3"), "root/obj/a3 must be the integer or a string with the integer");
}

fn get_config_param0() -> ConfigParam0 {
    let mut c = ConfigParam0::new();
    c.config_addr = [1; 32].into();
    c
}

fn get_config_param1() -> ConfigParam1 {
    let mut c = ConfigParam1::new();
    c.elector_addr = [1; 32].into();
    c
}

fn get_config_param7() -> ConfigParam7 {
    let mut ecc = ExtraCurrencyCollection::default();
    for i in 1..100 {
        ecc.set(&(i as u32), &VarUInteger32::from_two_u128(i * 100, i * 205).unwrap()).unwrap();
    }
    ConfigParam7 { to_mint: ecc }
}

fn get_config_param16() -> ConfigParam16 {
    let mut c = ConfigParam16::new();
    c.max_validators = Number16::new(23424).unwrap();
    c.max_main_validators = Number16::new(35553).unwrap();
    c.min_validators = Number16::new(11).unwrap();
    c
}

fn get_config_param17() -> ConfigParam17 {
    let mut c = ConfigParam17::new();
    c.min_stake = Coins::zero();
    c.max_stake = Coins::one();
    c.max_stake_factor = 12121;
    c
}

fn get_storage_prices() -> StoragePrices {
    let mut st = StoragePrices::new();
    st.bit_price_ps = 10;
    st.cell_price_ps = 20;
    st.mc_bit_price_ps = 30;
    st.mc_cell_price_ps = 40;
    st.utime_since = 50;
    st
}

fn get_config_param18() -> ConfigParam18 {
    let mut cp18 = ConfigParam18::default();
    for _ in 0..10 {
        cp18.insert(&get_storage_prices()).unwrap();
    }
    cp18
}

fn get_config_param19() -> GlobalId {
    786
}

fn get_gas_limit_prices() -> GasLimitsPrices {
    let mut glp = GasLimitsPrices {
        gas_price: 10,
        gas_limit: 20,
        gas_credit: 30,
        block_gas_limit: 40,
        freeze_due_limit: 50,
        delete_due_limit: 60,
        special_gas_limit: 70,
        flat_gas_limit: 80,
        flat_gas_price: 90,
        max_gas_threshold: 0,
    };
    glp.max_gas_threshold = glp.calc_max_gas_threshold(glp.gas_limit);
    glp
}

fn get_msg_forward_prices() -> MsgForwardPrices {
    MsgForwardPrices {
        lump_price: 10,
        bit_price: 20,
        cell_price: 30,
        ihr_price_factor: 40,
        first_frac: 50,
        next_frac: 60,
    }
}

fn get_cat_chain_config() -> CatchainConfig {
    let mut cc = CatchainConfig::new();
    cc.shuffle_mc_validators = true;
    cc.isolate_mc_validators = false;
    cc.mc_catchain_lifetime = 10;
    cc.shard_catchain_lifetime = 20;
    cc.shard_validators_lifetime = 30;
    cc.shard_validators_num = 40;
    cc
}

fn get_config_param31() -> ConfigParam31 {
    let mut cp31 = ConfigParam31::new();
    for _ in 1..10 {
        cp31.add_address(UInt256::rand().into());
    }
    cp31
}

fn get_workchain_desc() -> WorkchainDescr {
    let mut wc = WorkchainDescr::new();
    wc.enabled_since = 332;
    wc.accept_msgs = true;
    wc.active = false;
    wc.version = 1;
    wc.zerostate_file_hash = UInt256::rand();
    wc.zerostate_root_hash = UInt256::rand();

    wc.format = WorkchainFormat::Basic(WorkchainFormat1::with_params(123, 453454));
    wc
}

fn get_config_param11() -> ConfigParam11 {
    let normal_params = ConfigProposalSetup {
        min_tot_rounds: 1,
        max_tot_rounds: 2,
        min_wins: 3,
        max_losses: 4,
        min_store_sec: 5,
        max_store_sec: 6,
        bit_price: 7,
        cell_price: 8,
    };
    let critical_params = ConfigProposalSetup {
        min_tot_rounds: 10,
        max_tot_rounds: 20,
        min_wins: 30,
        max_losses: 40,
        min_store_sec: 50000,
        max_store_sec: 60000,
        bit_price: 70000,
        cell_price: 80000,
    };
    ConfigVotingSetup::new(&normal_params, &critical_params).unwrap()
}

fn get_config_param12() -> ConfigParam12 {
    let mut cp12 = ConfigParam12::new();

    for i in 0..10_i32 {
        let wc = get_workchain_desc();
        cp12.insert(i, &wc).unwrap();
    }
    cp12
}

fn get_config_param9() -> ConfigParam9 {
    let mut mp = MandatoryParams::default();
    for i in 1..100 {
        mp.add_key(&i).unwrap();
    }
    ConfigParam9 { mandatory_params: mp }
}

fn get_config_param10() -> ConfigParam10 {
    let mut cp = MandatoryParams::default();
    for i in 1..100 {
        cp.add_key(&i).unwrap();
    }
    ConfigParam10 { critical_params: cp }
}

fn get_config_param14() -> ConfigParam14 {
    ConfigParam14 {
        block_create_fees: BlockCreateFees {
            masterchain_block_fee: Coins::from(1458347523u64),
            basechain_block_fee: Coins::from(145800000000003u64),
        },
    }
}

fn get_config_param15() -> ConfigParam15 {
    ConfigParam15 {
        validators_elected_for: 10,
        elections_start_before: 20,
        elections_end_before: 30,
        stake_held_for: 40,
    }
}

fn get_config_param29() -> ConsensusConfig {
    ConsensusConfig {
        use_quic: false,
        new_catchain_ids: true,
        round_candidates: 10_u32 | 1,
        next_candidate_delay_ms: 20,
        consensus_timeout_ms: 30,
        fast_attempts: 40,
        attempt_duration: 50,
        catchain_max_deps: 60,
        max_block_bytes: 70,
        max_collated_bytes: 80,
        catchain_max_blocks_coeff: 0,
        proto_version: 0,
    }
}

fn get_config_param44() -> SuspendedAddressList {
    let mut cfg = SuspendedAddressList::default();
    cfg.set_suspended_until(1742976363);
    cfg.add_suspended_address(-1, [0; 32].into()).unwrap();
    cfg.add_suspended_address(0, [0xFF; 32].into()).unwrap();
    cfg
}

fn get_config_param45() -> PrecompiledContractsList {
    let mut cfg = PrecompiledContractsList::default();
    cfg.add(&[0; 32].into(), 157).unwrap();
    cfg.add(&[0xFF; 32].into(), 300).unwrap();
    cfg
}

fn get_config_param30() -> NewConsensusConfigAll {
    NewConsensusConfigAll {
        mc: Some(SimplexConfig {
            slots_per_leader_window: 4,
            noncritical_params: NoncriticalParams {
                target_rate_ms: 300,
                first_block_timeout_ms: 1000,
                max_leader_window_desync: 100,
                min_block_interval_ms: 111,
                no_empty_blocks_on_error_timeout_ms: 21_000,
                ..Default::default()
            },
            ..Default::default()
        }),
        shard: Some(SimplexConfig {
            slots_per_leader_window: 8,
            noncritical_params: NoncriticalParams {
                target_rate_ms: 200,
                first_block_timeout_ms: 500,
                max_leader_window_desync: 50,
                min_block_interval_ms: 222,
                no_empty_blocks_on_error_timeout_ms: 22_000,
                ..Default::default()
            },
            ..Default::default()
        }),
    }
}

fn get_block_limits(some_val: u32, extra_limits: bool) -> BlockLimits {
    let (c_limit, mq_limit) = if extra_limits {
        (
            Some(ParamLimits::with_limits(some_val + 10, some_val + 11, some_val + 12).unwrap()),
            Some(ImportedMsgQueueLimits::new(some_val + 100, some_val + 1001)),
        )
    } else {
        (None, None)
    };
    BlockLimits::with_limits(
        ParamLimits::with_limits(some_val + 1, some_val + 2, some_val + 3).unwrap(),
        ParamLimits::with_limits(some_val + 4, some_val + 5, some_val + 6).unwrap(),
        ParamLimits::with_limits(some_val + 7, some_val + 8, some_val + 9).unwrap(),
        c_limit,
        mq_limit,
    )
}

fn get_config_param_39() -> ConfigParam39 {
    let mut cp = ConfigParam39::default();
    let vstk = ValidatorSignedTempKey::construct_from_base64(
        "te6ccgEBAgEAkwABgkUBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ\
         ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAQCZMDAwMDAwMDAwMDAw\
         MDAwMDAwMDAwMDAwMDAwMDAwMDA46BJ4rNcGUgnAwuWyQw+RaHbPRm6ub11xlY\
         hzyXOQiirgIdZgABiJRdJFssg=",
    )
    .unwrap();
    cp.insert(&UInt256::from([1; 32]), &vstk).unwrap();
    let vstk = ValidatorSignedTempKey::construct_from_base64(
        "te6ccgEBAgEAkwABgkUGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBg\
         cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHAQCZMICAgICAgICAgICA\
         gICAgICAgICAgICAgICAgICAgICI6BJ4obim1cCeb6yST1ojiep2h7raTYuNUk\
         JEbwlPIjN4qOLAAHoYRdJF8Ug=",
    )
    .unwrap();
    cp.insert(&UInt256::from([1; 32]), &vstk).unwrap();
    cp
}

fn get_validator_set() -> ValidatorSet {
    let mut list = vec![];
    let key = SigPubKey::from_bytes(
        &base64_decode("39MLqLIVrzLqPCHCFpbn1/jILSbfNMtnr/7zOkKE1Ds=").unwrap(),
    )
    .unwrap();
    let vd = ValidatorDescr::with_params(key, 4, None);
    list.push(vd);
    let key = SigPubKey::from_bytes(
        &base64_decode("BIYYOFHTgVDIFzVLhuSZw2ne1J3zuv75zwYhAXb0+iY=").unwrap(),
    )
    .unwrap();
    let vd = ValidatorDescr::with_params(key, 5, None);
    list.push(vd);
    ValidatorSet::new(0, 100, 1, list).unwrap()
}

fn prepare_config_params() -> ConfigParams {
    let mut cp = ConfigParams::default();

    let c0 = ConfigParamEnum::ConfigParam0(get_config_param0());
    cp.set_config(c0).unwrap();

    let c1 = ConfigParamEnum::ConfigParam1(get_config_param1());
    cp.set_config(c1).unwrap();

    let c2 = ConfigParamEnum::ConfigParam2(ConfigParam2 { minter_addr: [123; 32].into() });
    cp.set_config(c2).unwrap();

    let c3 = ConfigParamEnum::ConfigParam3(ConfigParam3 { fee_collector_addr: [133; 32].into() });
    cp.set_config(c3).unwrap();

    let c4 = ConfigParamEnum::ConfigParam4(ConfigParam4 { dns_root_addr: [144; 32].into() });
    cp.set_config(c4).unwrap();

    let c5 = ConfigParamEnum::ConfigParam5(BurningConfig {
        blackhole_addr: Some([200; 32].into()),
        fee_burn_num: 17,
        fee_burn_denom: 55,
    });
    cp.set_config(c5).unwrap();

    let c6 = ConfigParamEnum::ConfigParam6(ConfigParam6 {
        mint_new_price: Coins::from(123u64),
        mint_add_price: Coins::from(1458347523u64),
    });
    cp.set_config(c6).unwrap();

    let c7 = ConfigParamEnum::ConfigParam7(get_config_param7());
    cp.set_config(c7).unwrap();

    let c8 = ConfigParamEnum::ConfigParam8(ConfigParam8 {
        global_version: GlobalVersion { version: 123, capabilities: 4567890 },
    });
    cp.set_config(c8).unwrap();

    let c9 = ConfigParamEnum::ConfigParam9(get_config_param9());
    cp.set_config(c9).unwrap();

    let c10 = ConfigParamEnum::ConfigParam10(get_config_param10());
    cp.set_config(c10).unwrap();

    let c11 = ConfigParamEnum::ConfigParam11(get_config_param11());
    cp.set_config(c11).unwrap();

    let c12 = ConfigParamEnum::ConfigParam12(get_config_param12());
    cp.set_config(c12).unwrap();

    let mut builder = BuilderData::new();
    builder.append_u32(100).unwrap();
    let c13 = ConfigParamEnum::ConfigParam13(ConfigParam13 { cell: builder.into_cell().unwrap() });
    cp.set_config(c13).unwrap();

    let c14 = ConfigParamEnum::ConfigParam14(get_config_param14());
    cp.set_config(c14).unwrap();

    let c15 = ConfigParamEnum::ConfigParam15(get_config_param15());
    cp.set_config(c15).unwrap();

    let c16 = ConfigParamEnum::ConfigParam16(get_config_param16());
    cp.set_config(c16).unwrap();

    let c17 = ConfigParamEnum::ConfigParam17(get_config_param17());
    cp.set_config(c17).unwrap();

    let c18 = ConfigParamEnum::ConfigParam18(get_config_param18());
    cp.set_config(c18).unwrap();

    let c19 = ConfigParamEnum::ConfigParam19(get_config_param19());
    cp.set_config(c19).unwrap();

    let c20 = ConfigParamEnum::ConfigParam20(get_gas_limit_prices());
    cp.set_config(c20).unwrap();

    let c21 = ConfigParamEnum::ConfigParam21(get_gas_limit_prices());
    cp.set_config(c21).unwrap();

    let cp22 = get_block_limits(22, false);
    let c22 = ConfigParamEnum::ConfigParam22(cp22);
    cp.set_config(c22).unwrap();

    let cp23 = get_block_limits(23, true);
    let c23 = ConfigParamEnum::ConfigParam23(cp23);
    cp.set_config(c23).unwrap();

    let c24 = ConfigParamEnum::ConfigParam24(get_msg_forward_prices());
    cp.set_config(c24).unwrap();

    let c25 = ConfigParamEnum::ConfigParam25(get_msg_forward_prices());
    cp.set_config(c25).unwrap();

    let c28 = ConfigParamEnum::ConfigParam28(get_cat_chain_config());
    cp.set_config(c28).unwrap();

    let c29 = ConfigParamEnum::ConfigParam29(get_config_param29());
    cp.set_config(c29).unwrap();

    let c31 = ConfigParamEnum::ConfigParam31(get_config_param31());
    cp.set_config(c31).unwrap();

    let cp32 = ConfigParam32::with_validator_set(get_validator_set());
    cp.set_config(ConfigParamEnum::ConfigParam32(cp32)).unwrap();

    let cp33 = ConfigParam33::with_validator_set(get_validator_set());
    cp.set_config(ConfigParamEnum::ConfigParam33(cp33)).unwrap();

    let cp34 = ConfigParam34::with_validator_set(get_validator_set());
    cp.set_config(ConfigParamEnum::ConfigParam34(cp34)).unwrap();

    let cp35 = ConfigParam35::with_validator_set(get_validator_set());
    cp.set_config(ConfigParamEnum::ConfigParam35(cp35)).unwrap();

    let cp36 = ConfigParam36::with_validator_set(get_validator_set());
    cp.set_config(ConfigParamEnum::ConfigParam36(cp36)).unwrap();

    let cp37 = ConfigParam37::with_validator_set(get_validator_set());
    cp.set_config(ConfigParamEnum::ConfigParam37(cp37)).unwrap();

    let cp39 = get_config_param_39();
    cp.set_config(ConfigParamEnum::ConfigParam39(cp39)).unwrap();

    let c40 = Default::default();
    cp.set_config(ConfigParamEnum::ConfigParam40(c40)).unwrap();

    let c43 = Default::default();
    cp.set_config(ConfigParamEnum::ConfigParam43(c43)).unwrap();

    let c44 = get_config_param44();
    cp.set_config(ConfigParamEnum::ConfigParam44(c44)).unwrap();

    let c45 = get_config_param45();
    cp.set_config(ConfigParamEnum::ConfigParam45(c45)).unwrap();

    let c45 = get_config_param45();
    cp.set_config(ConfigParamEnum::ConfigParam45(c45)).unwrap();

    let c30 = get_config_param30();
    cp.set_config(ConfigParamEnum::ConfigParam30(c30)).unwrap();

    let oracle_bridge_params = OracleBridgeParams::default();

    cp.set_config(ConfigParamEnum::ConfigParam71(oracle_bridge_params.clone())).unwrap();
    cp.set_config(ConfigParamEnum::ConfigParam72(oracle_bridge_params.clone())).unwrap();
    cp.set_config(ConfigParamEnum::ConfigParam73(oracle_bridge_params)).unwrap();

    let jetton_bridge_params = JettonBridgeParams::default();

    cp.set_config(ConfigParamEnum::ConfigParam79(jetton_bridge_params.clone())).unwrap();
    cp.set_config(ConfigParamEnum::ConfigParam81(jetton_bridge_params.clone())).unwrap();
    cp.set_config(ConfigParamEnum::ConfigParam82(jetton_bridge_params.clone())).unwrap();
    cp.set_config(ConfigParamEnum::ConfigParam83(jetton_bridge_params)).unwrap();

    cp
}

#[test]
fn test_config_params() {
    let cp = prepare_config_params();

    let check_params = |old: &ConfigParams, new: &ConfigParams| {
        for i in 0..45 {
            if old.config_present(i).unwrap() {
                let old_conf = old.config(i).unwrap().unwrap();
                let new_conf = new.config(i).unwrap().unwrap();
                assert_eq!(old_conf, new_conf);
            } else {
                assert!(!new.config_present(i).unwrap());
            }
        }
    };

    let mut json = serde_json::Map::<String, Value>::new();
    serialize_config(&mut json, &cp, SerializationMode::QServer).unwrap();
    let parsed_config = parse_config(json.get("config").unwrap().as_object().unwrap()).unwrap();
    check_params(&cp, &parsed_config);

    let mut json = serde_json::Map::<String, Value>::new();
    serialize_config(&mut json, &cp, SerializationMode::Debug).unwrap();
    let parsed_config = parse_config(json.get("config").unwrap().as_object().unwrap()).unwrap();
    check_params(&cp, &parsed_config);
}

// Reserved descriptor flags violate the schema constraint { flags = 0 }: the
// typed reader refuses them, and so does a configuration read from JSON.
#[test]
fn test_workchain_reserved_flags_are_refused() {
    let refused = |cp: &ConfigParams| match cp.config(12) {
        Ok(Some(ConfigParamEnum::ConfigParam12(p))) => p.workchains.get(&0).is_err(),
        Ok(_) => false,
        Err(_) => true,
    };
    let mut wc = get_workchain_desc();
    wc.flags = 0x345;
    let mut cp12 = ConfigParam12::new();
    cp12.insert(0, &wc).unwrap();
    let mut cp = ConfigParams::default();
    cp.set_config(ConfigParamEnum::ConfigParam12(cp12)).unwrap();
    assert!(refused(&cp));

    let mut valid = ConfigParams::default();
    let mut cp12 = ConfigParam12::new();
    cp12.insert(0, &get_workchain_desc()).unwrap();
    valid.set_config(ConfigParamEnum::ConfigParam12(cp12)).unwrap();
    assert!(!refused(&valid));
    let mut json = serde_json::Map::<String, Value>::new();
    serialize_config(&mut json, &valid, SerializationMode::QServer).unwrap();
    let mut config = json.get("config").unwrap().as_object().unwrap().clone();
    let p12 = config.get_mut("p12").unwrap().as_array_mut().unwrap();
    p12[0].as_object_mut().unwrap().insert("flags".to_string(), 0x345.into());
    let parsed = parse_config(&config);
    assert!(parsed.map_or(true, |cp| refused(&cp)));
}

#[test]
fn test_parse_config_params() {
    let cp = prepare_config_params();
    for index in 0..45 {
        if let Ok(param) = serialize_config_param(&cp, index) {
            println!("{}: {}", index, param);
            let config = serde_json::from_str(&param).unwrap();
            let cp_new = parse_config_with_mandatory_params(&config, &[index]).unwrap();
            assert_eq!(cp.config(index).unwrap(), cp_new.config(index).unwrap());
        }
    }
}

#[test]
fn test_parse_block_proof() {
    let boc = include_bytes!("data/block_proof");
    let ethalon_proof = rtos_block::BlockProof::construct_from_bytes(boc).unwrap();
    let json = serde_json::from_str(include_str!("data/proof-ethalon.json")).unwrap();

    let parsed_proof = parse_block_proof(&json, ethalon_proof.proof_for.file_hash.clone()).unwrap();
    assert_eq!(ethalon_proof, parsed_proof);
    assert_eq!(boc.as_slice(), &parsed_proof.write_to_bytes().unwrap());
}

/// Test backward compatibility: parse old JSON format without signature_type field
/// This ensures migration from old codebase to new codebase works seamlessly
#[test]
fn test_parse_block_proof_legacy_format_without_signature_type() {
    use rtos_block::BlockSignaturesVariant;

    let boc = include_bytes!("data/block_proof");
    let ethalon_proof = rtos_block::BlockProof::construct_from_bytes(boc).unwrap();

    // Parse legacy JSON without signature_type field
    let json = serde_json::from_str(include_str!("data/proof-ethalon-legacy.json")).unwrap();
    let parsed_proof = parse_block_proof(&json, ethalon_proof.proof_for.file_hash.clone()).unwrap();

    // Verify it parses as Ordinary variant (the default)
    match parsed_proof.signatures.as_ref().unwrap() {
        rtos_block::BlockSignaturesVariant::SimplexPq(_) => panic!("expected classical carrier"),
        BlockSignaturesVariant::Ordinary(sig) => {
            // Verify the signatures match the original
            assert_eq!(
                sig.validator_info.validator_list_hash_short,
                ethalon_proof
                    .signatures
                    .as_ref()
                    .unwrap()
                    .validator_info()
                    .validator_list_hash_short
            );
            assert_eq!(
                sig.validator_info.catchain_seqno,
                ethalon_proof.signatures.as_ref().unwrap().validator_info().catchain_seqno
            );
            assert_eq!(
                sig.pure_signatures.weight(),
                ethalon_proof.signatures.as_ref().unwrap().pure_signatures().unwrap().weight()
            );
        }
        BlockSignaturesVariant::Simplex(_) => {
            panic!("Legacy format should parse as Ordinary, not Simplex");
        }
    }

    // Verify proof_for matches
    assert_eq!(parsed_proof.proof_for, ethalon_proof.proof_for);
}

/// Test that explicit signature_type=ordinary also works
#[test]
fn test_parse_block_proof_explicit_ordinary_signature_type() {
    use rtos_block::BlockSignaturesVariant;

    let boc = include_bytes!("data/block_proof");
    let ethalon_proof = rtos_block::BlockProof::construct_from_bytes(boc).unwrap();

    // Parse JSON with explicit signature_type: "ordinary"
    let json = serde_json::from_str(include_str!("data/proof-ethalon.json")).unwrap();
    let parsed_proof = parse_block_proof(&json, ethalon_proof.proof_for.file_hash.clone()).unwrap();

    // Verify it parses as Ordinary variant
    match parsed_proof.signatures.as_ref().unwrap() {
        rtos_block::BlockSignaturesVariant::SimplexPq(_) => panic!("expected classical carrier"),
        BlockSignaturesVariant::Ordinary(_) => {
            // Expected
        }
        BlockSignaturesVariant::Simplex(_) => {
            panic!("Explicit ordinary should parse as Ordinary, not Simplex");
        }
    }

    // Binary roundtrip should match original
    assert_eq!(boc.as_slice(), &parsed_proof.write_to_bytes().unwrap());
}

#[test]
fn test_parse_block_proof_with_simplex_signatures() {
    use rtos_block::{
        BlockProof, BlockSignaturesPure, BlockSignaturesSimplex, BlockSignaturesVariant,
        CryptoSignature, CryptoSignaturePair, UInt256, ValidatorBaseInfo,
    };

    // Load a real block proof from test data
    let boc = include_bytes!("data/block_proof");
    let original_proof = rtos_block::BlockProof::construct_from_bytes(boc).unwrap();

    // Create simplex signatures
    let mut pure_signatures = BlockSignaturesPure::new();
    pure_signatures.set_weight(12345678);
    pure_signatures.add_sigpair(CryptoSignaturePair {
        node_id_short: UInt256::from([0x11; 32]),
        sign: CryptoSignature::with_r_s(&[0x22; 32], &[0x33; 32]),
    });

    let validator_info = ValidatorBaseInfo::with_params(99999, 88888);
    let session_id = UInt256::from([0xBB; 32]);
    let slot = 123u32;
    let candidate_data = vec![0x12, 0x34, 0x56, 0x78];
    let data = BlockSignaturesSimplex::bytes_to_cell_tree(&candidate_data).unwrap();

    let simplex_sigs = BlockSignaturesSimplex::new_finalize(
        validator_info,
        pure_signatures,
        session_id.clone(),
        slot,
        data,
    );

    // Create proof with simplex signatures
    let proof = BlockProof::with_params(
        original_proof.proof_for.clone(),
        original_proof.root.clone(),
        Some(BlockSignaturesVariant::Simplex(simplex_sigs)),
    );

    // Serialize to JSON
    let json_map = crate::db_serialize_block_proof("_id", &proof).unwrap();

    // Parse back from JSON
    let parsed_proof = parse_block_proof(&json_map, proof.proof_for.file_hash.clone()).unwrap();

    // Verify the signatures match
    match parsed_proof.signatures.as_ref().unwrap() {
        rtos_block::BlockSignaturesVariant::SimplexPq(_) => panic!("expected classical carrier"),
        BlockSignaturesVariant::Simplex(s) => {
            assert_eq!(s.session_id, session_id);
            assert_eq!(s.slot, slot);
            assert!(s.is_final);
            assert_eq!(s.validator_info.validator_list_hash_short, 99999);
            assert_eq!(s.validator_info.catchain_seqno, 88888);
            assert_eq!(s.pure_signatures.weight(), 12345678);
        }
        BlockSignaturesVariant::Ordinary(_) => {
            panic!("Expected Simplex signatures, got Ordinary");
        }
    }

    // Verify proof_for matches
    assert_eq!(parsed_proof.proof_for, proof.proof_for);
}

#[test]
fn test_simplex_protocol_version_json_round_trip_and_rejection() {
    for version in 0..=3 {
        let mut cp = prepare_config_params();
        let mut value = get_config_param30();
        value.mc.as_mut().unwrap().protocol_version = version;
        cp.set_config(ConfigParamEnum::ConfigParam30(value)).unwrap();
        let encoded = serialize_config_param(&cp, 30).unwrap();
        let json: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        let parsed = parse_config_with_mandatory_params(json.as_object().unwrap(), &[30]).unwrap();
        assert_eq!(cp.config(30).unwrap(), parsed.config(30).unwrap());
        // A malformed present field must never become protocol version zero.
        for invalid in [
            serde_json::json!(256),
            serde_json::json!(-1),
            serde_json::json!("2"),
            serde_json::json!(null),
        ] {
            let mut bad = json.clone();
            bad["p30"]["mc"]["protocol_version"] = invalid;
            assert!(parse_config_with_mandatory_params(bad.as_object().unwrap(), &[30]).is_err());
        }
    }
}

#[test]
fn test_pq_validator_config_json_admission() {
    use rtos_block::{
        derive_consensus_key_id, PqConsensusKey, ValidatorDescr, MLDSA44_PUBLIC_KEY_BYTES,
    };
    let key = vec![7; MLDSA44_PUBLIC_KEY_BYTES];
    let pq = ValidatorDescr::with_pq_params(
        UInt256::from([1; 32]),
        PqConsensusKey {
            algorithm_id: 1,
            key_id: derive_consensus_key_id(1, &key),
            public_key: key,
        },
        3,
        UInt256::from([2; 32]),
    );
    let members = vec![
        ValidatorDescr::with_params(SigPubKey::from_bytes(&[3; 32]).unwrap(), 1, None),
        ValidatorDescr::with_params(
            SigPubKey::from_bytes(&[4; 32]).unwrap(),
            2,
            Some(UInt256::from([5; 32])),
        ),
        pq,
    ];
    let mut cp = ConfigParams::default();
    cp.set_config(ConfigParamEnum::ConfigParam34(ConfigParam34::with_validator_set(
        ValidatorSet::new(10, 100, 1, members).unwrap(),
    )))
    .unwrap();
    let json: Value = serde_json::from_str(&serialize_config_param(&cp, 34).unwrap()).unwrap();
    let parse = |v: &Value| parse_config_with_mandatory_params(v.as_object().unwrap(), &[34]);
    let parsed = parse(&json).unwrap();
    assert_eq!(cp.config(34).unwrap(), parsed.config(34).unwrap());
    for (field, value) in [
        ("key_type", serde_json::json!("unknown")),
        ("key_type", serde_json::json!(null)),
        ("algorithm_id", serde_json::json!(2)),
        ("algorithm_id", serde_json::json!(65537)),
        ("algorithm_id", serde_json::json!("1")),
        ("algorithm_id", serde_json::json!(-1)),
        ("key_id", serde_json::json!("00".repeat(32))),
        ("validator_id", serde_json::json!("00".repeat(32))),
        ("adnl_addr", serde_json::json!("00".repeat(32))),
        ("adnl_addr", serde_json::json!("invalid")),
        ("public_key", serde_json::json!("07".repeat(1311))),
        ("public_key", serde_json::json!("07".repeat(8193))),
    ] {
        let mut bad = json.clone();
        bad["p34"]["list"][2][field] = value;
        assert!(parse(&bad).is_err(), "invalid {field}");
    }
    for field in ["key_type", "algorithm_id", "key_id", "validator_id", "adnl_addr"] {
        let mut bad = json.clone();
        bad["p34"]["list"][2].as_object_mut().unwrap().remove(field);
        assert!(parse(&bad).is_err(), "missing {field}");
    }
    let mut bad = json.clone();
    bad["p34"]["list"][0]["adnl_addr"] = serde_json::json!(false);
    assert!(parse(&bad).is_err());
    let mut bad = json.clone();
    bad["p34"]["list"][0]["key_id"] = serde_json::json!("00".repeat(32));
    assert!(parse(&bad).is_err());
}

#[test]
fn test_consensus_quic_json_round_trip() {
    let mut cp = prepare_config_params();
    let mut p29 = get_config_param29();
    p29.use_quic = true;
    cp.set_config(ConfigParamEnum::ConfigParam29(p29)).unwrap();
    let mut json: Value = serde_json::from_str(&serialize_config_param(&cp, 29).unwrap()).unwrap();
    let parsed = parse_config_with_mandatory_params(json.as_object().unwrap(), &[29]).unwrap();
    assert_eq!(cp.config(29).unwrap(), parsed.config(29).unwrap());
    json["p29"]["use_quic"] = serde_json::json!("true");
    assert!(parse_config_with_mandatory_params(json.as_object().unwrap(), &[29]).is_err());
}

#[test]
fn test_pq_block_proof_json_round_trip_and_no_classical_fallback() {
    use rtos_block::{BlockProof, BlockSignaturesSimplexPq, BlockSignaturesVariant};
    let text = include_str!("../../../block/tests/data/pq-block-signature-vectors.txt");
    let row: Vec<_> =
        text.lines().find(|l| l.starts_with("valid-1\t")).unwrap().split('\t').collect();
    let pq = BlockSignaturesSimplexPq::construct_from_bytes(&hex::decode(row[4]).unwrap()).unwrap();
    // Only codec coverage: the public proof and carrier are intentionally unrelated.
    let mut proof = BlockProof::construct_from_bytes(include_bytes!("data/block_proof")).unwrap();
    proof.signatures = Some(BlockSignaturesVariant::SimplexPq(pq));
    let json = crate::db_serialize_block_proof("_id", &proof).unwrap();
    let parse = |json: &serde_json::Map<String, Value>| {
        parse_block_proof(json, proof.proof_for.file_hash.clone())
    };
    assert_eq!(parse(&json).unwrap().signatures, proof.signatures);
    for invalid in [serde_json::json!("unknown"), serde_json::json!(null), serde_json::json!(7)] {
        let mut bad = json.clone();
        bad.insert("signature_type".into(), invalid);
        assert!(parse(&bad).is_err());
    }
    for (field, value) in [
        ("algorithm_id", serde_json::json!(2)),
        ("algorithm_id", serde_json::json!(65537)),
        ("signature", serde_json::json!("00")),
        ("validator_id", serde_json::json!("xx")),
    ] {
        let mut bad = Value::Object(json.clone());
        bad["signatures"][0][field] = value;
        assert!(parse(bad.as_object().unwrap()).is_err());
    }
    let mut bad = json.clone();
    bad.insert("signatures".into(), serde_json::json!(false));
    assert!(parse(&bad).is_err());
    let mut bad = json.clone();
    bad.remove("signatures");
    assert!(parse(&bad).is_err());
    let mut bad = json.clone();
    bad.insert("sig_count".into(), serde_json::json!(401));
    assert!(parse(&bad).is_err());

    let Some(BlockSignaturesVariant::SimplexPq(pq)) = proof.signatures.as_mut() else {
        unreachable!();
    };
    for (index, algorithm_id) in
        [rtos_block::MLDSA65_ALGORITHM_ID, rtos_block::MLDSA87_ALGORITHM_ID].into_iter().enumerate()
    {
        pq.signatures.push(rtos_block::PqBlockSignaturePair {
            validator_id: UInt256::from([0x65 + index as u8; 32]),
            algorithm_id,
            signature: vec![0x51; rtos_block::consensus_signature_bytes(algorithm_id).unwrap()],
        });
    }
    pq.sig_count += 2;
    let json = crate::db_serialize_block_proof("_id", &proof).unwrap();
    let parsed = parse_block_proof(&json, proof.proof_for.file_hash.clone()).unwrap();
    assert_eq!(parsed.signatures, proof.signatures);

    let mut bad = Value::Object(json);
    bad["signatures"][1]["algorithm_id"] = serde_json::json!(rtos_block::MLDSA87_ALGORITHM_ID);
    assert!(parse_block_proof(bad.as_object().unwrap(), proof.proof_for.file_hash.clone()).is_err());
}

#[test]
fn test_size_limits_v3_json() {
    for loads in [None, Some(0), Some(77), Some(u32::MAX)] {
        let limits = rtos_block::SizeLimitsConfig {
            max_transaction_library_loads: loads,
            max_total_msg_bits: 2000,
            max_total_msg_cells: 0,
            out_msg_queue_size_hard_limit: 123,
            out_msg_queue_size_soft_limit: u32::MAX,
            ..Default::default()
        };
        let mut cp = prepare_config_params();
        cp.set_config(ConfigParamEnum::ConfigParam43(limits)).unwrap();
        let json: Value = serde_json::from_str(&serialize_config_param(&cp, 43).unwrap()).unwrap();
        let parse = |v: &Value| parse_config_with_mandatory_params(v.as_object().unwrap(), &[43]);
        assert_eq!(cp.config(43).unwrap(), parse(&json).unwrap().config(43).unwrap());
        for field in [
            "max_transaction_library_loads",
            "max_total_msg_bits",
            "max_total_msg_cells",
            "out_msg_queue_size_hard_limit",
            "out_msg_queue_size_soft_limit",
        ] {
            for invalid in
                [serde_json::json!(-1), serde_json::json!(4294967296u64), serde_json::json!(true)]
            {
                let mut bad = json.clone();
                bad["p43"][field] = invalid;
                assert!(parse(&bad).is_err(), "accepted invalid {field}");
            }
        }
        let mut absent = json.clone();
        for field in [
            "max_transaction_library_loads",
            "max_total_msg_bits",
            "max_total_msg_cells",
            "out_msg_queue_size_hard_limit",
            "out_msg_queue_size_soft_limit",
        ] {
            absent["p43"].as_object_mut().unwrap().remove(field);
        }
        let decoded = parse(&absent).unwrap().size_limits_config().unwrap();
        assert_eq!(decoded.out_msg_queue_size_hard_limit, 18000);
        assert_eq!(decoded.out_msg_queue_size_soft_limit, 12000);
        assert_eq!(decoded.max_transaction_library_loads, None);
        assert_eq!(decoded.max_total_msg_bits, rtos_block::MAX_MSG_BITS * 5 / 2);
        assert_eq!(decoded.max_total_msg_cells, rtos_block::MAX_MSG_CELLS * 5 / 2);
    }
}

#[test]
fn test_storage_prices_json_uses_time_keys() {
    let price = |since| {
        serde_json::json!({"utime_since": since, "bit_price_ps": 1,
        "cell_price_ps": 2, "mc_bit_price_ps": 3, "mc_cell_price_ps": 4})
    };
    let json = serde_json::json!({"p18": [price(300), price(100), price(200)]});
    let parsed = parse_config_with_mandatory_params(json.as_object().unwrap(), &[18]).unwrap();
    let Some(ConfigParamEnum::ConfigParam18(prices)) = parsed.config(18).unwrap() else {
        panic!("missing storage prices")
    };
    assert_eq!(
        prices.prices().unwrap().iter().map(|p| p.utime_since).collect::<Vec<_>>(),
        vec![100, 200, 300]
    );
}
