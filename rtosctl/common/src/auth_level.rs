// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The authentication level of chain data a client reads, and the failures
//! that keep a value from reaching a level.
//!
//! Every client entry that returns chain data returns a [`Leveled`] value. The
//! level states what this process itself checked, never what a field name or
//! the answering endpoint suggests. `docs/authentication-levels.md` lists
//! every entry and its level.

use rtos_block::{BlockIdExt, UInt256};
use std::fmt;

/// Who ran the code whose result an [`AuthLevel::Executed`] value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Executor {
    /// The answering endpoint executed the code over its own state; the
    /// result is that endpoint's claim.
    Endpoint,
    /// This process executed the code over state it holds.
    Local,
}

/// Why this process trusts the anchor an [`AuthLevel::Proven`] value is bound
/// to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorTrust {
    /// The caller named the anchor and vouches for it, for example a block
    /// from an authenticated archive.
    CallerTrusted,
    /// The answering endpoint reported the anchor as its own newest block.
    /// The proofs bind the value to that block, but nothing in this process
    /// authenticated the block.
    EndpointReported,
}

/// The point a proof binds a value to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anchor {
    /// A block: the value is read through Merkle proofs whose root is this
    /// block's root hash.
    Block(BlockIdExt),
    /// A transaction: the value is a hash chain that starts at this
    /// transaction.
    Transaction { lt: u64, hash: UInt256 },
}

impl fmt::Display for Anchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Block(block) => write!(f, "block {block}"),
            Self::Transaction { lt, hash } => {
                write!(f, "transaction {lt}:{}", hash.to_hex_string())
            }
        }
    }
}

/// What this process checked about a value of chain data.
///
/// The variants are not an ordered scale: an executed result is not "more"
/// or "less" authentic than a downloaded one. Only [`AuthLevel::Proven`] and
/// [`AuthLevel::FinalAuthenticated`] are bound to the chain by a proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthLevel {
    /// Decoded and structurally valid. Nothing names a source for it and
    /// nothing binds it to the chain.
    Parsed,
    /// Parsed from the answer of a remote endpoint to this query. The value is
    /// that endpoint's claim; no proof binds it to any block.
    Downloaded,
    /// The result of executing code, such as a get-method.
    Executed { by: Executor },
    /// Bound by proofs that this process checked to `anchor`. The value is as
    /// authentic as the anchor, and `trust` says why the anchor is trusted.
    Proven { anchor: Anchor, trust: AnchorTrust },
    /// Bound to a block whose finality this process verified from its local
    /// pin, through the history authenticator.
    FinalAuthenticated,
}

impl AuthLevel {
    /// Whether a proof this process checked binds the value to the chain.
    pub fn is_proven(&self) -> bool {
        matches!(self, Self::Proven { .. } | Self::FinalAuthenticated)
    }

    /// Whether the value is bound to a block whose finality this process
    /// verified.
    pub fn is_final_authenticated(&self) -> bool {
        matches!(self, Self::FinalAuthenticated)
    }

    /// A stable short name for logs and command output.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Parsed => "parsed",
            Self::Downloaded => "downloaded",
            Self::Executed { by: Executor::Endpoint } => "executed-by-endpoint",
            Self::Executed { by: Executor::Local } => "executed-locally",
            Self::Proven { trust: AnchorTrust::CallerTrusted, .. } => "proven-to-caller-anchor",
            Self::Proven { trust: AnchorTrust::EndpointReported, .. } => {
                "proven-to-endpoint-reported-anchor"
            }
            Self::FinalAuthenticated => "final-authenticated",
        }
    }
}

impl fmt::Display for AuthLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proven { anchor, .. } => write!(f, "{} ({anchor})", self.name()),
            _ => f.write_str(self.name()),
        }
    }
}

/// Why a value could not be read at the level its caller needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthFailure {
    /// The answer lacks a proof that authentication needs, or the source
    /// cannot carry one. The value cannot be authenticated. It is never read
    /// as absent, empty or default.
    Unauthenticatable { missing: String },
    /// A proof is present but does not bind the value to its anchor: a
    /// foreign block, a wrong root, a value other than the proven one.
    Rejected { reason: String },
    /// The value is bound by a proof, but to an anchor weaker than the caller
    /// requires.
    InsufficientLevel { have: AuthLevel },
}

impl AuthFailure {
    pub fn unauthenticatable(missing: impl Into<String>) -> Self {
        Self::Unauthenticatable { missing: missing.into() }
    }

    pub fn rejected(reason: impl Into<String>) -> Self {
        Self::Rejected { reason: reason.into() }
    }

    /// The authentication failure inside `error`, if it is one. Any other
    /// error, such as a transport failure, returns `None`.
    pub fn of(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }

    /// Whether `error` reports a value that cannot be authenticated.
    pub fn is_unauthenticatable(error: &anyhow::Error) -> bool {
        matches!(Self::of(error), Some(Self::Unauthenticatable { .. }))
    }
}

impl fmt::Display for AuthFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthenticatable { missing } => {
                write!(f, "not authenticatable: {missing}")
            }
            Self::Rejected { reason } => write!(f, "authentication rejected: {reason}"),
            Self::InsufficientLevel { have } => {
                write!(f, "the value is only {have}, not final-authenticated")
            }
        }
    }
}

impl std::error::Error for AuthFailure {}

/// A value of chain data together with its authentication level. The value
/// is read through a method that names the level the caller accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leveled<T> {
    value: T,
    level: AuthLevel,
}

impl<T> Leveled<T> {
    pub fn new(value: T, level: AuthLevel) -> Self {
        Self { value, level }
    }

    /// The answer of a remote endpoint, with no proof.
    pub fn downloaded(value: T) -> Self {
        Self::new(value, AuthLevel::Downloaded)
    }

    /// A value bound by checked proofs to `anchor`.
    pub fn proven(value: T, anchor: Anchor, trust: AnchorTrust) -> Self {
        Self::new(value, AuthLevel::Proven { anchor, trust })
    }

    pub fn level(&self) -> &AuthLevel {
        &self.level
    }

    /// The value, for display or inspection next to its level.
    pub fn value(&self) -> &T {
        &self.value
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Leveled<U> {
        Leveled { value: f(self.value), level: self.level }
    }

    pub fn try_map<U, E>(self, f: impl FnOnce(T) -> Result<U, E>) -> Result<Leveled<U>, E> {
        Ok(Leveled { value: f(self.value)?, level: self.level })
    }

    /// The value, only if a checked proof binds it to the chain. A value
    /// without a proof is reported as not authenticatable.
    pub fn require_proof(self) -> Result<T, AuthFailure> {
        if self.level.is_proven() {
            return Ok(self.value);
        }
        Err(AuthFailure::unauthenticatable(format!(
            "the value is only {}, and no proof binds it to the chain",
            self.level
        )))
    }

    /// The value, only if it is bound to a block whose finality this process
    /// verified. A value with no proof is not authenticatable; a value proven
    /// to a weaker anchor has an insufficient level.
    pub fn require_final(self) -> Result<T, AuthFailure> {
        if self.level.is_final_authenticated() {
            return Ok(self.value);
        }
        if self.level.is_proven() {
            return Err(AuthFailure::InsufficientLevel { have: self.level });
        }
        Err(AuthFailure::unauthenticatable(format!(
            "the value is only {}, and no proof binds it to the chain",
            self.level
        )))
    }

    /// The value at whatever level it has. Callers use this only where they
    /// state a trust choice, such as relying on an operator-configured
    /// endpoint for display or for a value the chain checks again.
    pub fn accept_unproven(self) -> T {
        self.value
    }

    pub fn into_parts(self) -> (T, AuthLevel) {
        (self.value, self.level)
    }
}

#[cfg(test)]
#[path = "auth_level_tests.rs"]
mod tests;
