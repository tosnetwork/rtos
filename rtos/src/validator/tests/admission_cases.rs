// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Governing configurations that no session entry may admit.
//!
//! Each case mutates an otherwise admitted governing configuration in one
//! critical field. The session entries (current, future and observer groups
//! of the validator manager, and the backfill authentication of a retired
//! session, ordinary and bounded) must refuse every case before any session
//! capability exists. None of them may fall back to another consensus.
use rtos_block::{
    BuilderData, Cell, ConfigParam16, ConfigParam8, ConfigParamEnum, ConfigParams, GlobalVersion,
    HashmapType, IBitstring, NewConsensusConfigAll, Number16, PqConsensusPolicy, Result,
    Serializable, SimplexConfig,
};

/// Which session entries a case is refused on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Scope {
    /// Every manager entry and the backfill authentication.
    Everywhere,
    /// Only the masterchain selection is unadmitted: masterchain sessions are
    /// refused on every entry, shard sessions are not affected.
    MasterchainOnly,
    /// The validator manager refuses every group; a retired session's
    /// authentication does not read this field.
    ManagerOnly,
}

pub(crate) struct AdmissionCase {
    pub name: &'static str,
    pub scope: Scope,
    /// Fragments of the refusal the backfill authentication may report, one
    /// per derivation that words it differently; each names the admission
    /// check that refused, not a later identity mismatch.
    pub refusal: &'static [&'static str],
    pub mutate: fn(&mut ConfigParams) -> Result<()>,
}

fn with_carrier_version(config: &mut ConfigParams, version: u16) -> Result<()> {
    let mut carrier = config.consensus_config()?;
    carrier.proto_version = version;
    config.set_config(ConfigParamEnum::ConfigParam29(carrier))
}

fn selected(config: &ConfigParams, masterchain: bool) -> Result<SimplexConfig> {
    let selected = if masterchain {
        config.get_mc_simplex_config()?
    } else {
        config.get_shard_simplex_config()?
    };
    selected.ok_or_else(|| rtos_block::error!("the base configuration has no Param30"))
}

/// Set the protocol version of the masterchain selection and, when given, of
/// the shard selection; an unchanged selection keeps its version.
fn with_versions(config: &mut ConfigParams, mc: u8, shard: Option<u8>) -> Result<()> {
    let mut mc_config = selected(config, true)?;
    let mut shard_config = selected(config, false)?;
    mc_config.protocol_version = mc;
    if let Some(shard) = shard {
        shard_config.protocol_version = shard;
    }
    config.set_config(ConfigParamEnum::ConfigParam30(NewConsensusConfigAll {
        mc: Some(mc_config),
        shard: Some(shard_config),
    }))
}

fn set_raw(config: &mut ConfigParams, index: u32, value: &BuilderData) -> Result<()> {
    config.config_params.set_builder(index.write_to_bitstring()?, value)?;
    Ok(())
}

fn reference_to(cell: Cell) -> Result<BuilderData> {
    let mut value = BuilderData::new();
    value.checked_append_reference(cell)?;
    Ok(value)
}

fn remove(config: &mut ConfigParams, index: u32) -> Result<()> {
    config.config_params.remove(index.write_to_bitstring()?)?;
    Ok(())
}

/// Param30 whose two selections are the given raw cells.
fn raw_param30(config: &mut ConfigParams, mc: Cell, shard: Cell) -> Result<()> {
    let mut wrapper = BuilderData::new();
    wrapper.append_u8(0x10)?;
    wrapper.append_bit_one()?;
    wrapper.checked_append_reference(mc)?;
    wrapper.append_bit_one()?;
    wrapper.checked_append_reference(shard)?;
    set_raw(config, 30, &reference_to(wrapper.into_cell()?)?)
}

fn raw_both(config: &mut ConfigParams, cell: Cell) -> Result<()> {
    raw_param30(config, cell.clone(), cell)
}

fn simplex_v2_cell(flags: u8) -> Result<Cell> {
    let mut cell = BuilderData::new();
    cell.append_u8(0x22)?;
    cell.append_u8(flags)?;
    cell.append_u32(4)?;
    cell.append_bit_zero()?;
    cell.into_cell()
}

fn policy_version_active(config: &mut ConfigParams) -> Result<()> {
    let mut version = config.get_global_version().unwrap_or(GlobalVersion::default());
    version.version = version.version.max(17);
    config.set_config(ConfigParamEnum::ConfigParam8(ConfigParam8 { global_version: version }))
}

fn launch_limits(config: &mut ConfigParams, max: u32, main: u32, min: u32) -> Result<()> {
    config.set_config(ConfigParamEnum::ConfigParam16(ConfigParam16 {
        max_validators: Number16::new(max)?,
        max_main_validators: Number16::new(main)?,
        min_validators: Number16::new(min)?,
    }))
}

/// The unadmitted governing configurations, one critical field each.
pub(crate) fn cases() -> Vec<AdmissionCase> {
    use Scope::*;
    vec![
        // Param30: unknown protocol versions, missing and malformed selections.
        AdmissionCase {
            name: "param30-version-3",
            scope: Everywhere,
            refusal: &["protocol version 3"],
            mutate: |config| with_versions(config, 3, Some(3)),
        },
        AdmissionCase {
            name: "param30-masterchain-version-3",
            scope: MasterchainOnly,
            refusal: &["protocol version 3"],
            mutate: |config| with_versions(config, 3, None),
        },
        AdmissionCase {
            name: "param30-absent",
            scope: Everywhere,
            refusal: &["Param30"],
            mutate: |config| remove(config, 30),
        },
        AdmissionCase {
            name: "param30-no-selection",
            scope: Everywhere,
            refusal: &["Param30"],
            mutate: |config| {
                config.set_config(ConfigParamEnum::ConfigParam30(NewConsensusConfigAll::default()))
            },
        },
        AdmissionCase {
            name: "param30-null-selection",
            scope: Everywhere,
            refusal: &["Param30", "constructor tag `#20`"],
            mutate: |config| {
                let mut null = BuilderData::new();
                null.append_u8(0x20)?;
                raw_both(config, null.into_cell()?)
            },
        },
        AdmissionCase {
            name: "param30-dictionary-value-without-reference",
            scope: Everywhere,
            refusal: &["invalid ConfigParam30 dictionary value"],
            mutate: |config| set_raw(config, 30, &BuilderData::new()),
        },
        AdmissionCase {
            name: "param30-unknown-wrapper",
            scope: Everywhere,
            refusal: &["consensus config wrapper tag"],
            mutate: |config| {
                let mut wrapper = BuilderData::new();
                wrapper.append_u8(0x11)?;
                wrapper.append_bit_zero()?;
                wrapper.append_bit_zero()?;
                set_raw(config, 30, &reference_to(wrapper.into_cell()?)?)
            },
        },
        AdmissionCase {
            name: "param30-reserved-flags",
            scope: Everywhere,
            refusal: &["reserved flags"],
            mutate: |config| raw_both(config, simplex_v2_cell(0x08)?),
        },
        AdmissionCase {
            name: "param30-unknown-constructor",
            scope: Everywhere,
            refusal: &[""],
            mutate: |config| {
                let mut unknown = BuilderData::new();
                unknown.append_u8(0x23)?;
                raw_both(config, unknown.into_cell()?)
            },
        },
        AdmissionCase {
            name: "param30-trailing-data",
            scope: Everywhere,
            refusal: &["trailing data"],
            mutate: |config| {
                let mut trailing = BuilderData::from_cell(&simplex_v2_cell(4)?)?;
                trailing.append_bit_one()?;
                raw_both(config, trailing.into_cell()?)
            },
        },
        // Other critical fields: the session carrier, the catchain schedule,
        // the committee, the signature policy and the launch limits.
        AdmissionCase {
            name: "param29-absent",
            scope: Everywhere,
            refusal: &["no ConsensusConfig"],
            mutate: |config| remove(config, 29),
        },
        AdmissionCase {
            name: "param29-unknown-constructor",
            scope: Everywhere,
            refusal: &[""],
            mutate: |config| {
                let mut unknown = BuilderData::new();
                unknown.append_u8(0xda)?;
                unknown.append_u8(0)?;
                set_raw(config, 29, &reference_to(unknown.into_cell()?)?)
            },
        },
        // Param29 carries the network carrier profile; only versions 0, 1 and
        // the T0 carrier 5 are known.
        AdmissionCase {
            name: "param29-carrier-version-2",
            scope: Everywhere,
            refusal: &["carrier version"],
            mutate: |config| with_carrier_version(config, 2),
        },
        AdmissionCase {
            name: "param29-carrier-version-6",
            scope: Everywhere,
            refusal: &["carrier version"],
            mutate: |config| with_carrier_version(config, 6),
        },
        AdmissionCase {
            name: "param29-carrier-version-max",
            scope: Everywhere,
            refusal: &["carrier version"],
            mutate: |config| with_carrier_version(config, u16::MAX),
        },
        AdmissionCase {
            name: "param28-absent",
            scope: Everywhere,
            refusal: &["CatchainConfig"],
            mutate: |config| remove(config, 28),
        },
        AdmissionCase {
            name: "param34-absent",
            scope: Everywhere,
            refusal: &[""],
            mutate: |config| remove(config, 34),
        },
        AdmissionCase {
            name: "param49-unknown-suite",
            scope: Everywhere,
            refusal: &["ConfigParam 49"],
            mutate: |config| {
                policy_version_active(config)?;
                config.set_config(ConfigParamEnum::ConfigParam49(PqConsensusPolicy {
                    suites: 0x08 | 1,
                }))
            },
        },
        AdmissionCase {
            name: "param49-before-policy-version",
            scope: Everywhere,
            refusal: &["ConfigParam 49"],
            mutate: |config| {
                let mut version = config.get_global_version().unwrap_or(GlobalVersion::default());
                version.version = version.version.min(16);
                config.set_config(ConfigParamEnum::ConfigParam8(ConfigParam8 {
                    global_version: version,
                }))?;
                config.set_config(ConfigParamEnum::ConfigParam49(PqConsensusPolicy { suites: 1 }))
            },
        },
        AdmissionCase {
            name: "param16-absent",
            scope: ManagerOnly,
            refusal: &[""],
            mutate: |config| remove(config, 16),
        },
        AdmissionCase {
            name: "param16-invalid-shape",
            scope: ManagerOnly,
            refusal: &[""],
            mutate: |config| {
                let mut short = BuilderData::new();
                short.append_u32(0x0015_0015)?;
                set_raw(config, 16, &reference_to(short.into_cell()?)?)
            },
        },
        AdmissionCase {
            name: "param16-above-launch-ceiling",
            scope: ManagerOnly,
            refusal: &[""],
            mutate: |config| launch_limits(config, 22, 21, 1),
        },
        AdmissionCase {
            name: "param16-unordered",
            scope: ManagerOnly,
            refusal: &[""],
            mutate: |config| launch_limits(config, 21, 2, 3),
        },
        AdmissionCase {
            name: "param28-shard-committee-above-launch-ceiling",
            scope: ManagerOnly,
            refusal: &[""],
            mutate: |config| {
                let mut catchain = config.catchain_config()?;
                catchain.shard_validators_num = 22;
                config.set_config(ConfigParamEnum::ConfigParam28(catchain))
            },
        },
        AdmissionCase {
            name: "param34-above-param16-limit",
            scope: ManagerOnly,
            refusal: &[""],
            mutate: |config| launch_limits(config, 1, 1, 1),
        },
    ]
}
