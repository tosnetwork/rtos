/*
 * Copyright (C) 2019-2024 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("Invalid argument: {0}")]
    InvalidArg(String),
    #[error("Invalid data: {0}")]
    InvalidData(String),
    #[error("Invalid operation: {0}")]
    InvalidOperation(String),
    #[error("{0}")]
    ValidatorReject(String),
    #[error("{0}")]
    ValidatorSoftReject(String),
    #[error("Timeout {0}")]
    Timeout(String),
}

/// An engine operation for which this engine has no source. The caller gets a
/// refusal it can classify by type, never a panic and never a default value.
#[derive(Clone, Debug, thiserror::Error)]
#[error("Engine operation {0} has no source in this engine")]
pub struct UnsupportedEngineOperation(pub &'static str);

impl UnsupportedEngineOperation {
    pub fn is(error: &rtos_block::Error) -> bool {
        error.downcast_ref::<UnsupportedEngineOperation>().is_some()
    }
}

/// A masterchain state was refused by AUTH policy admission and is never
/// adopted. Callers classify by this type, never by the message text.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{0}")]
pub struct AuthPolicyRefused(pub String);

impl AuthPolicyRefused {
    pub fn is(error: &rtos_block::Error) -> bool {
        error.downcast_ref::<AuthPolicyRefused>().is_some()
    }
}
