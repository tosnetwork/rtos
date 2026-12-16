// Copyright (C) 2026 TOS Blockchain Teams
// SPDX-License-Identifier: GPL-3.0-only

pub(crate) mod catchup;
pub(crate) mod catchup_policy;
pub(crate) mod discovery;
pub(crate) mod legacy_archive;

const MAX_SHARD_CLIENT_LAG: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyncReason {
    ShardClientLag,
    Fresh,
    NewerKeyBlock,
    StaleValidator,
    StaleNonValidator,
}

impl SyncReason {
    pub(crate) fn is_synced(self) -> bool {
        matches!(self, Self::Fresh | Self::StaleValidator)
    }
}

/// Classify ordinary synchronization in wire-reference order. Avoid loading
/// the applied block handle when the shard cursor already requires archive
/// synchronization, and only check membership after the key-block test.
pub(crate) fn classify<E>(
    masterchain: u32,
    shard_client: u32,
    applied_time: impl FnOnce() -> Result<(u32, u32), E>,
    known_key_block: impl FnOnce() -> u32,
    is_validator: impl FnOnce() -> bool,
) -> Result<SyncReason, E> {
    classify_with_lag(
        masterchain,
        shard_client,
        MAX_SHARD_CLIENT_LAG,
        applied_time,
        known_key_block,
        is_validator,
    )
}

pub(crate) fn classify_after_catchup<E>(
    masterchain: u32,
    shard_client: u32,
    applied_time: impl FnOnce() -> Result<(u32, u32), E>,
    known_key_block: impl FnOnce() -> u32,
    is_validator: impl FnOnce() -> bool,
) -> Result<SyncReason, E> {
    classify_with_lag(
        masterchain,
        shard_client,
        catchup_policy::POST_CATCHUP_SHARD_LAG,
        applied_time,
        known_key_block,
        is_validator,
    )
}

fn classify_with_lag<E>(
    masterchain: u32,
    shard_client: u32,
    max_shard_lag: u32,
    applied_time: impl FnOnce() -> Result<(u32, u32), E>,
    known_key_block: impl FnOnce() -> u32,
    is_validator: impl FnOnce() -> bool,
) -> Result<SyncReason, E> {
    if shard_client.saturating_add(max_shard_lag) < masterchain {
        return Ok(SyncReason::ShardClientLag);
    }
    let (generated, now) = applied_time()?;
    if u64::from(generated) + 80 > u64::from(now) {
        return Ok(SyncReason::Fresh);
    }
    if masterchain < known_key_block() {
        return Ok(SyncReason::NewerKeyBlock);
    }
    Ok(if is_validator() { SyncReason::StaleValidator } else { SyncReason::StaleNonValidator })
}

#[cfg(test)]
mod tests {
    use super::{classify, SyncReason};

    #[test]
    fn masterchain_sync_freshness_boundary() {
        let generated = 1_800_000_000;
        let check = |generated, now| {
            classify(1, 1, || Ok::<_, ()>((generated, now)), || 0, || false).unwrap().is_synced()
        };
        for (age, fresh) in [(79, true), (80, false), (81, false)] {
            assert_eq!(check(generated, generated + age), fresh, "age {age}");
        }
        assert!(check(generated, generated - 1));
        assert!(check(u32::MAX - 79, u32::MAX));
        assert!(!check(u32::MAX - 80, u32::MAX));
    }

    #[test]
    fn shard_lag_saturates_and_takes_precedence() {
        let tip = u32::MAX;
        let stalled = classify::<()>(
            tip,
            tip - 17,
            || panic!("a lagging shard cursor already determines the result"),
            || panic!("key block should not be inspected"),
            || panic!("membership should not be inspected"),
        );
        assert_eq!(stalled, Ok(SyncReason::ShardClientLag));

        let fresh = classify(
            tip,
            tip - 15,
            || Ok::<_, ()>((100, 179)),
            || panic!("a fresh tip precedes the key-block check"),
            || panic!("a fresh tip precedes the membership check"),
        );
        assert_eq!(fresh, Ok(SyncReason::Fresh));
    }
}
