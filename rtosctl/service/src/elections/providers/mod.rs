/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
mod default;
mod proven_elector;
mod traits;

pub use default::DefaultElectionsProvider;
#[cfg(test)]
pub(crate) use proven_elector::tests::fixture_state;
pub use proven_elector::{
    FixedStateProvider, LocalGetMethod, ProvenContractProvider, reference_stack_text,
    run_get_method_locally,
};
pub use traits::*;
