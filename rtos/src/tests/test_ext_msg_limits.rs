// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! External message limits come from ConfigParam 43 of an authenticated
//! masterchain state, as in the reference node: its size and depth fields
//! bound admission, the defaults (64 KiB, depth 512) apply when the
//! parameter is absent or unreadable, and the message BOC is read with at
//! most one root.

use crate::{
    collator_test_bundle::create_engine_allocated,
    ext_messages::{create_ext_message, ExtMsgLimits, MessagesPool},
    shard_state::ShardStateStuff,
};
use rtos_block::{
    write_boc, BlockIdExt, BuilderData, Cell, ConfigParamEnum, Deserializable,
    ExternalInboundMessageHeader, IBitstring, Message, MsgAddressExt, MsgAddressInt, Result,
    Serializable, ShardIdent, ShardStateUnsplit, SizeLimitsConfig, SliceData, UInt256,
};
use std::sync::Arc;

/// What ConfigParam 43 of the fixture masterchain state holds.
pub(crate) enum Param43 {
    Absent,
    Unreadable,
    Limits { max_size: u32, max_depth: u16 },
}

/// A masterchain zerostate whose configuration carries `param43`, read
/// through the authenticated zerostate path: its file hash and root hash
/// must match the pinned block id.
pub(crate) fn authenticated_mc_state(param43: Param43) -> Result<Arc<ShardStateStuff>> {
    let mut state =
        ShardStateUnsplit::construct_from_bytes(include_bytes!("static/zerostate.boc"))?;
    let mut extra = state.read_custom()?.ok_or_else(|| rtos_block::error!("no mc extra"))?;
    let key = 43u32.write_to_bitstring()?;
    extra.config.config_params.remove(key.clone())?;
    match param43 {
        Param43::Absent => {}
        Param43::Unreadable => {
            let mut garbage = BuilderData::new();
            garbage.append_u8(0xff)?;
            let mut value = BuilderData::new();
            value.checked_append_reference(garbage.into_cell()?)?;
            extra.config.config_params.set_builder(key, &value)?;
        }
        Param43::Limits { max_size, max_depth } => {
            extra.config.set_config(ConfigParamEnum::ConfigParam43(SizeLimitsConfig {
                max_ext_msg_size: max_size,
                max_ext_msg_depth: max_depth,
                ..SizeLimitsConfig::default()
            }))?;
        }
    }
    state.write_custom(Some(&extra))?;
    let root = state.serialize()?;
    let bytes = write_boc(&root)?;
    let id = BlockIdExt::with_params(
        ShardIdent::masterchain(),
        0,
        root.repr_hash().clone(),
        UInt256::calc_file_hash(&bytes),
    );
    ShardStateStuff::deserialize_zerostate(
        id,
        &bytes,
        #[cfg(feature = "telemetry")]
        &crate::collator_test_bundle::create_engine_telemetry(),
        &create_engine_allocated(),
    )
}

pub(crate) fn limits_of(param43: Param43) -> Result<ExtMsgLimits> {
    Ok(ExtMsgLimits::from_config(authenticated_mc_state(param43)?.config_params()?))
}

/// An inbound external message whose body holds `chains` chains of
/// `links` cells each; a `full` link carries 127 distinct data bytes.
pub(crate) fn external_message(
    salt: u8,
    chains: usize,
    links: usize,
    full: bool,
) -> Result<(Vec<u8>, Cell)> {
    let header = ExternalInboundMessageHeader {
        src: MsgAddressExt::with_extern(SliceData::from_raw(vec![salt], 8))?,
        dst: MsgAddressInt::with_standart(None, 0, [7; 32].into())?,
        ..Default::default()
    };
    let mut message = Message::with_ext_in_header(header);
    let mut body = BuilderData::new();
    body.append_u8(salt)?;
    for chain in 0..chains {
        let mut next: Option<Cell> = None;
        for link in 0..links {
            let mut cell = BuilderData::new();
            cell.append_u16(chain as u16)?;
            cell.append_u32(link as u32)?;
            if full {
                cell.append_raw(&[salt; 121], 968)?;
            }
            if let Some(next) = next.take() {
                cell.checked_append_reference(next)?;
            }
            next = Some(cell.into_cell()?);
        }
        if let Some(next) = next {
            body.checked_append_reference(next)?;
        }
    }
    message.set_body(SliceData::load_builder(body)?);
    let root = message.serialize()?;
    Ok((write_boc(&root)?, root))
}

#[test]
fn ext_msg_limits_are_read_from_authenticated_param43() -> Result<()> {
    assert_eq!(
        limits_of(Param43::Limits { max_size: 300, max_depth: 4 })?,
        ExtMsgLimits { max_size: 300, max_depth: 4 }
    );
    assert_eq!(
        limits_of(Param43::Limits { max_size: 1 << 20, max_depth: 700 })?,
        ExtMsgLimits { max_size: 1 << 20, max_depth: 700 }
    );
    // The reference falls back to its defaults when the parameter is absent
    // or does not parse.
    let defaults = ExtMsgLimits { max_size: 65535, max_depth: 512 };
    assert_eq!(ExtMsgLimits::default(), defaults);
    assert_eq!(limits_of(Param43::Absent)?, defaults);
    assert_eq!(limits_of(Param43::Unreadable)?, defaults);
    Ok(())
}

#[test]
fn ext_message_size_follows_param43() -> Result<()> {
    let (bytes, _) = external_message(1, 1, 2, false)?;
    let size = u32::try_from(bytes.len())?;
    let exact = limits_of(Param43::Limits { max_size: size, max_depth: 512 })?;
    create_ext_message(&bytes, exact)?;
    let below = limits_of(Param43::Limits { max_size: size - 1, max_depth: 512 })?;
    let error = create_ext_message(&bytes, below).unwrap_err().to_string();
    assert!(error.contains("too large"), "{error}");

    // Above the 64 KiB default and well within depth 512: admitted only
    // when Param43 raises the size.
    let (big, root) = external_message(2, 3, 200, true)?;
    assert!(big.len() > 65535 && root.repr_depth() < 300, "{} {}", big.len(), root.repr_depth());
    assert!(create_ext_message(&big, limits_of(Param43::Absent)?).is_err());
    create_ext_message(&big, limits_of(Param43::Limits { max_size: 1 << 20, max_depth: 512 })?)?;
    Ok(())
}

#[test]
fn ext_message_depth_follows_param43() -> Result<()> {
    let (bytes, root) = external_message(5, 1, 10, false)?;
    let depth = root.repr_depth();
    // The reference refuses a depth equal to the limit.
    let at = limits_of(Param43::Limits { max_size: 65535, max_depth: depth })?;
    let error = create_ext_message(&bytes, at).unwrap_err().to_string();
    assert!(error.contains("too deep"), "{error}");
    let above = limits_of(Param43::Limits { max_size: 65535, max_depth: depth + 1 })?;
    create_ext_message(&bytes, above)?;

    // Deeper than the default 512, admitted only when Param43 allows it.
    let (deep, root) = external_message(6, 1, 600, false)?;
    assert!(root.repr_depth() >= 512);
    assert!(create_ext_message(&deep, limits_of(Param43::Absent)?).is_err());
    create_ext_message(&deep, limits_of(Param43::Limits { max_size: 1 << 20, max_depth: 700 })?)?;
    Ok(())
}

/// A BOC whose header declares a second root is refused at the header,
/// before the root list or any cell is read: a header cut right after its
/// counts gives the same refusal.
#[test]
fn ext_message_boc_with_a_second_root_is_refused_at_its_header() -> Result<()> {
    let (_, first) = external_message(7, 1, 1, false)?;
    let (_, second) = external_message(8, 1, 1, false)?;
    let two = rtos_block::write_boc_multi(vec![first, second])?;
    let limits = ExtMsgLimits::default();
    let error = create_ext_message(&two, limits).unwrap_err().to_string();
    assert!(error.contains("at most 1 allowed"), "{error}");
    // magic (4), flags (1), offset size (1), then cells, roots and absent
    // counts of `ref_size` bytes each: nothing after them.
    let ref_size = usize::from(two[4] & 0b111);
    let header = &two[..6 + 3 * ref_size];
    let error = create_ext_message(header, limits).unwrap_err().to_string();
    assert!(error.contains("at most 1 allowed"), "{error}");
    Ok(())
}

/// Pool admission of an overlay broadcast reads the limits of the last
/// applied masterchain state; without one the node is not ready.
#[tokio::test]
async fn broadcast_pool_admission_uses_the_last_applied_param43() -> Result<()> {
    struct StateEngine(Option<Arc<ShardStateStuff>>);
    #[async_trait::async_trait]
    impl crate::engine_traits::EngineOperations for StateEngine {
        async fn load_last_applied_mc_state(&self) -> Result<Arc<ShardStateStuff>> {
            self.0.clone().ok_or_else(|| rtos_block::error!("not ready"))
        }
    }
    let (bytes, _) = external_message(9, 1, 2, false)?;
    let size = u32::try_from(bytes.len())?;
    let (pool, _applied) = MessagesPool::new(1000, None);
    let admit = |engine: StateEngine| {
        let bytes = bytes.clone();
        let pool = &pool;
        async move {
            crate::engine_operations::admit_ext_msg_broadcast(&engine, pool, &bytes, 1000).await
        }
    };
    let small = authenticated_mc_state(Param43::Limits { max_size: size - 1, max_depth: 512 })?;
    let error = admit(StateEngine(Some(small))).await.unwrap_err().to_string();
    assert!(error.contains("too large"), "{error}");
    assert!(admit(StateEngine(None)).await.is_err());
    assert_eq!(pool.total_messages(), 0, "a refused message reached the pool");
    let fits = authenticated_mc_state(Param43::Limits { max_size: size, max_depth: 512 })?;
    admit(StateEngine(Some(fits))).await?;
    assert_eq!(pool.total_messages(), 1);
    Ok(())
}

#[test]
fn param43_key_is_the_reference_index() -> Result<()> {
    let state = authenticated_mc_state(Param43::Limits { max_size: 1234, max_depth: 56 })?;
    let config = state.config_params()?;
    let key = 43u32.write_to_bitstring()?;
    assert!(config.config_params.get(key)?.is_some());
    assert_eq!(config.size_limits_config()?.max_ext_msg_size, 1234);
    Ok(())
}
