/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::commands::{
    rtosctl::{
        auth_cmd::AuthCmd, automation_cmd::AutomationCmd, config_cmd::ConfigCmd,
        deploy_cmd::DeployCmd, key_cmd::KeyCmd, lite_cmd::LiteCmd, service_api_cmd::ApiCmd,
        service_cmd::ServiceCmd, vote_cmd::VoteCmd,
    },
    ton_http_api::get_config_param_cmd::GetConfigParamCmd,
};

#[derive(clap::Subcommand, Clone)]
pub enum Commands {
    // TOS HTTP API
    #[command(name = "config-param")]
    GetConfigParam(GetConfigParamCmd),
    // REST API
    #[command(name = "api")]
    Api(ApiCmd),
    // Authentication user management (vault-backed)
    #[command(name = "auth")]
    Auth(AuthCmd),
    /// Contracts task automation (auto-deploy / auto-topup)
    #[command(name = "automation")]
    Automation(AutomationCmd),
    // Configuration management
    #[command(name = "config")]
    Config(ConfigCmd),
    // Deploy (wallets, contracts)
    #[command(name = "deploy")]
    Deploy(DeployCmd),
    // Key management
    #[command(name = "key")]
    Key(KeyCmd),
    // Proof-checked lite queries at a trusted block
    #[command(name = "lite")]
    Lite(LiteCmd),
    // Start as service
    #[command(name = "service")]
    Service(ServiceCmd),
    // Config proposals voting
    #[command(name = "vote")]
    Vote(VoteCmd),
}
