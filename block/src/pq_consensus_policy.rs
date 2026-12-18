// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only

use crate::{
    config_read_budget::{lookup, ConfigReadBudget},
    dictionary::hashmapaug::HashmapAugType,
    error, fail, Account, BuilderData, Cell, CellType, ConfigParam8, ConfigParamEnum, ConfigParams,
    Deserializable, HashmapE, HashmapType, IBitstring, Result, Serializable, ShardAccounts,
    SliceData, ValidatorSet, MLDSA44_ALGORITHM_ID, MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID,
};

const POLICY_TAG: u8 = 0xa2;
const RETIREMENT_TAG: u8 = 0xa3;
const POLICY_MIN_VERSION: u32 = 17;
const GENESIS_SUITE: u8 = consensus_suite_bit(MLDSA44_ALGORITHM_ID);
const ALL_SUITES: u8 = GENESIS_SUITE
    | consensus_suite_bit(MLDSA65_ALGORITHM_ID)
    | consensus_suite_bit(MLDSA87_ALGORITHM_ID);

/// The CP49/50 policy bit for a consensus wire algorithm, or zero for an unknown algorithm.
pub const fn consensus_suite_bit(algorithm_id: u16) -> u8 {
    match algorithm_id {
        MLDSA44_ALGORITHM_ID => 1,
        MLDSA87_ALGORITHM_ID => 2,
        MLDSA65_ALGORITHM_ID => 4,
        _ => 0,
    }
}

/// ConfigParam 49, the admitted consensus signature suites.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PqConsensusPolicy {
    pub suites: u8,
}

impl Deserializable for PqConsensusPolicy {
    fn read_from(&mut self, slice: &mut SliceData) -> Result<()> {
        let tag = slice.get_next_byte()?;
        if tag != POLICY_TAG {
            fail!(Self::invalid_tag(tag.into()));
        }
        self.suites = slice.get_next_byte()?;
        Ok(())
    }
}

impl Serializable for PqConsensusPolicy {
    fn write_to(&self, builder: &mut BuilderData) -> Result<()> {
        builder.append_u8(POLICY_TAG)?.append_u8(self.suites)?;
        Ok(())
    }
}

/// ConfigParam 50, Elector's staged retirement of consensus signature suites.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PqConsensusRetirement {
    pub sequence: u64,
    pub suites: u8,
    pub acknowledged: bool,
}

impl Deserializable for PqConsensusRetirement {
    fn read_from(&mut self, slice: &mut SliceData) -> Result<()> {
        let tag = slice.get_next_byte()?;
        if tag != RETIREMENT_TAG {
            fail!(Self::invalid_tag(tag.into()));
        }
        self.sequence = slice.get_next_u64()?;
        self.suites = slice.get_next_byte()?;
        self.acknowledged = slice.get_next_bit()?;
        Ok(())
    }
}

impl Serializable for PqConsensusRetirement {
    fn write_to(&self, builder: &mut BuilderData) -> Result<()> {
        builder
            .append_u8(RETIREMENT_TAG)?
            .append_u64(self.sequence)?
            .append_u8(self.suites)?
            .append_bit_bool(self.acknowledged)?;
        Ok(())
    }
}

impl ConfigParams {
    fn consensus_policy_version_active(version: Option<Cell>) -> Result<bool> {
        let Some(version) = version else {
            return Ok(false);
        };
        crate::proof::require_proof_cell(&version)?;
        let version = ConfigParam8::construct_from_full_cell(version)?;
        Ok(version.global_version.version >= POLICY_MIN_VERSION)
    }

    fn read_consensus_policy(
        mut param: impl FnMut(u32) -> Result<Option<Cell>>,
    ) -> Result<Option<u8>> {
        let Some(cell) = param(49)? else {
            return Ok(None);
        };
        crate::proof::require_proof_cell(&cell)?;
        let policy = PqConsensusPolicy::construct_from_full_cell(cell)?;
        if policy.suites == 0
            || policy.suites & !ALL_SUITES != 0
            || !Self::consensus_policy_version_active(param(8)?)?
        {
            fail!("invalid consensus signature policy (ConfigParam 49)");
        }
        Ok(Some(policy.suites))
    }

    fn explicit_consensus_policy(&self) -> Result<Option<u8>> {
        Self::read_consensus_policy(|index| self.config_param_reference(index))
    }

    /// Read the consensus suite mask from the governing configuration.
    pub fn consensus_signature_policy_mask(&self) -> Result<u8> {
        Ok(self.explicit_consensus_policy()?.unwrap_or(GENESIS_SUITE))
    }

    /// Read the governing mask, charging for CP49 and for CP8 when the policy is explicit.
    pub fn consensus_signature_policy_mask_bounded(
        &self,
        budget: &dyn ConfigReadBudget,
    ) -> Result<u8> {
        let policy = Self::read_consensus_policy(|index| {
            lookup(budget, 32)?;
            self.config_param_reference(index)
        })?;
        Ok(policy.unwrap_or(GENESIS_SUITE))
    }

    fn consensus_retirement(&self, explicit_policy: bool) -> Result<PqConsensusRetirement> {
        let Some(ConfigParamEnum::ConfigParam50(retirement)) = self.config(50)? else {
            return Ok(PqConsensusRetirement::default());
        };
        if !explicit_policy
            || retirement.sequence == 0
            || retirement.suites & !ALL_SUITES != 0
            || (retirement.suites == 0 && retirement.acknowledged)
        {
            fail!("invalid consensus signature retirement request (ConfigParam 50)");
        }
        Ok(retirement)
    }

    fn validate_active_consensus_validator_sets(&self, policy: Option<u8>) -> Result<()> {
        // Previous validator sets (32/33) remain usable for proving earlier blocks.
        for index in [34, 35, 36, 37] {
            let Some(root) = self.config_param_reference(index)? else {
                continue;
            };
            let validators = ValidatorSet::unpack_with_cache(root, true)?;
            let (suites, has_classical) = validators.consensus_suite_summary();
            if policy.is_some() && has_classical {
                fail!("consensus signature policy requires post-quantum validator descriptors");
            }
            if suites & !policy.unwrap_or(GENESIS_SUITE) != 0 {
                return crate::refuse_consensus_input(
                    crate::ConsensusRefusal::UnacceptedAlgorithm,
                    format!("ConfigParam {index} has a disallowed consensus signature suite"),
                );
            }
        }
        Ok(())
    }

    pub(crate) fn validate_consensus_signature_config(&self) -> Result<()> {
        let policy = self.explicit_consensus_policy()?;
        self.validate_active_consensus_validator_sets(policy)?;
        self.consensus_retirement(policy.is_some())?;
        Ok(())
    }

    /// Validate the policy change between consecutive masterchain states. The accounts
    /// must be from the new masterchain state when acknowledgement or removal is checked.
    pub fn validate_consensus_signature_transition(
        &self,
        next: &Self,
        new_accounts: Option<&ShardAccounts>,
    ) -> Result<()> {
        if self.root().is_none() || next.root().is_none() {
            fail!("configuration root is missing");
        }
        let old_policy = self.explicit_consensus_policy()?;
        let new_policy = next.explicit_consensus_policy()?;
        if old_policy.is_some() && new_policy.is_none() {
            fail!("consensus signature policy cannot be removed");
        }
        if old_policy.is_none()
            && new_policy.is_some()
            && !Self::consensus_policy_version_active(self.config_param_reference(8)?)?
        {
            fail!("consensus signature policy requires committed global version 17");
        }
        let before = self.consensus_retirement(old_policy.is_some())?;
        let after = next.consensus_retirement(new_policy.is_some())?;
        if after.sequence < before.sequence
            || (after.sequence == before.sequence
                && (after.suites != before.suites || (before.acknowledged && !after.acknowledged)))
            || (after.sequence > before.sequence && after.acknowledged)
        {
            fail!("invalid consensus signature retirement sequence");
        }

        let old_suites = old_policy.unwrap_or(GENESIS_SUITE);
        let new_suites = new_policy.unwrap_or(GENESIS_SUITE);
        if after.sequence > before.sequence
            && ((after.suites & old_suites & new_suites) != after.suites
                || after.suites == new_suites)
        {
            fail!("invalid suites in consensus signature retirement request");
        }
        if before.suites != 0 || after.suites != 0 {
            for index in [0, 1] {
                let same_address = match (
                    self.config_param_reference(index)?,
                    next.config_param_reference(index)?,
                ) {
                    (Some(old), Some(new)) => old.repr_hash() == new.repr_hash(),
                    _ => false,
                };
                if !same_address {
                    fail!(
                        "Config and Elector addresses are pinned during signature suite retirement"
                    );
                }
            }
        }
        let removed = old_suites & !new_suites;
        if (new_suites & !old_suites) & after.suites != 0
            || (removed != 0 && (!before.acknowledged || removed & before.suites != removed))
        {
            fail!("consensus signature suite removal requires a committed Elector acknowledgement");
        }
        if (!before.acknowledged && after.acknowledged) || removed != 0 {
            let retiring = removed | if after.acknowledged { after.suites } else { 0 };
            next.check_retiring_elector_candidates(new_accounts, retiring)?;
        }
        next.validate_active_consensus_validator_sets(new_policy)
    }

    fn check_retiring_elector_candidates(
        &self,
        new_accounts: Option<&ShardAccounts>,
        retiring: u8,
    ) -> Result<()> {
        let accounts = new_accounts.ok_or_else(|| {
            error!("Elector account state is required to retire a consensus signature suite")
        })?;
        let address = self
            .config_param_reference(1)?
            .ok_or_else(|| error!("cannot read Elector address from ConfigParam 1"))?;
        let address = SliceData::load_cell(address)?.get_next_slice(256)?;
        let entry = accounts
            .get_as_slice(&address)?
            .filter(|entry| entry.remaining_bits() == 320 && entry.remaining_references() == 1)
            .ok_or_else(|| error!("cannot read Elector from the new masterchain state"))?;

        let account = entry.reference(0)?;
        if account.cell_type() != CellType::Ordinary
            || !SliceData::load_cell_ref(&account)?.get_next_bit()?
        {
            fail!("cannot extract persistent data from Elector account state");
        }
        let account = Account::construct_from_full_cell(account)?;
        let data = account
            .data()
            .ok_or_else(|| error!("cannot extract persistent data from Elector account state"))?;
        if data.cell_type() != CellType::Ordinary {
            fail!("cannot read the active election from Elector");
        }
        let Some(election) = SliceData::load_cell_ref(data)?.get_next_maybe_reference()? else {
            return Ok(());
        };
        if election.cell_type() != CellType::Ordinary {
            fail!("cannot read election candidates from Elector");
        }
        let mut election = SliceData::load_cell(election)?;
        election.move_by(64)?;
        skip_coins(&mut election)?;
        skip_coins(&mut election)?;
        let members = election.get_next_maybe_reference()?;
        if election.remaining_bits() != 2 || election.remaining_references() != 0 {
            fail!("cannot read election candidates from Elector");
        }
        let candidates = HashmapE::with_hashmap(256, members);
        if !candidates.iterate_slices(|_, mut candidate| {
            skip_coins(&mut candidate)?;
            candidate.move_by(32 + 32 + 256 + 256)?;
            if candidate.remaining_bits() != 16 || candidate.remaining_references() != 1 {
                return Ok(false);
            }
            let bit = consensus_suite_bit(candidate.get_next_u16()?);
            Ok(bit != 0 && bit & retiring == 0)
        })? {
            fail!("Elector still has a candidate using a retiring suite or an invalid candidate");
        }
        Ok(())
    }
}

fn skip_coins(slice: &mut SliceData) -> Result<()> {
    let bytes = slice.get_next_int(4)? as usize;
    slice.move_by(bytes * 8)
}

#[cfg(test)]
#[path = "tests/test_pq_consensus_policy.rs"]
mod tests;
