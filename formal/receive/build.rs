// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Takes the phases that move money out of the production source, unchanged.
use std::{env, fs, path::PathBuf};

fn read(path: &str) -> String {
    println!("cargo:rerun-if-changed={path}");
    fs::read_to_string(path).unwrap()
}

/// From the only `start` to the only `end` after it.
fn part<'a>(s: &'a str, start: &str, end: &str) -> &'a str {
    assert_eq!(s.matches(start).count(), 1, "ambiguous {start}");
    let rest = &s[s.find(start).unwrap()..];
    assert_eq!(rest.matches(end).count(), 1, "ambiguous {end}");
    &rest[..rest.find(end).unwrap()]
}

/// The only function that starts with `start` in the only `scope`, with its indentation of four.
fn method<'a>(s: &'a str, scope: &str, start: &str) -> &'a str {
    assert_eq!(s.matches(scope).count(), 1, "ambiguous {scope}");
    let rest = &s[s.find(scope).unwrap()..];
    let rest = &rest[..rest.find("\n}\n").unwrap()];
    assert_eq!(rest.matches(start).count(), 1, "ambiguous {start}");
    let rest = &rest[rest.find(start).unwrap()..];
    &rest[..rest.find("\n    }\n").unwrap() + 7]
}

/// A type or an implementation at the start of a line, to its closing brace.
fn item<'a>(s: &'a str, start: &str) -> &'a str {
    assert_eq!(s.matches(start).count(), 1, "ambiguous {start}");
    let rest = &s[s.find(start).unwrap() + 1..];
    &rest[..rest.find("\n}\n").unwrap() + 3]
}

/// All of the bounce, and the writing of the message that it returns.
fn returned(phases: &str, messages: &str, options: &str) -> String {
    let phase = part(phases, "    fn bounce_phase(\n", "    fn add_messages(\n");
    let add = method(phases, "\npub trait TransactionExecutor {", "    fn add_messages(\n");
    let written = [
        "\npub struct NewBounceOriginalInfo {",
        "\nimpl Serializable for NewBounceOriginalInfo {",
        "\npub struct NewBounceComputePhaseInfo {",
        "\nimpl Serializable for NewBounceComputePhaseInfo {",
        "\npub enum BouncedByPhase {",
        "\npub struct NewBounceBody {",
        "\nimpl Serializable for NewBounceBody {",
        "\nimpl Serializable for InternalMessageHeader {",
        "\nimpl Serializable for Message {",
    ]
    .map(|start| item(messages, start))
    .concat()
    // Takes the place of the derive, whose other traits nothing here uses.
    .replace("pub enum BouncedByPhase", "#[derive(Clone, Copy)]\npub enum BouncedByPhase")
    .replace("    #[default]\n", "");
    let tag =
        part(messages, "pub const NEW_BOUNCE_BODY_TAG", "impl Serializable for NewBounceBody");
    let scope = "\nimpl Message {";
    let as_is = method(messages, scope, "    pub fn serialize_as_is(");
    let layout = method(messages, scope, "    pub fn serialize_with_params(");
    let time = method(messages, scope, "    pub fn set_at_and_lt(");
    let option = item(options, "\nimpl<T: Serializable> Serializable for Option<T> {");
    let flags =
        part(phases, "pub const EXTRA_FLAG_NEW_BOUNCE_FORMAT", "\nconst RESULT_CODE_LIB_BAD_CELL");
    format!(
        "{flags}\n{tag}{written}{option}impl Message {{\n{as_is}{layout}{time}}}\n\
         impl Node {{\n{phase}{add}}}\n"
    )
}

/// The end of a transaction, from where the phases are over, and how an account is changed and written.
fn kept(phases: &str, ordinary: &str, accounts: &str, messages: &str, options: &str) -> String {
    let end = part(
        ordinary,
        "        if account.is_uninit() && acc_balance.is_zero()? {",
        "        tr.write_description(&TransactionDescr::Ordinary(description))?;",
    );
    let settled =
        part(phases, "pub(crate) fn settle_end_status(", "pub(crate) const MAX_ACTIONS: usize");
    let options_left_out = part(
        phases,
        "pub(crate) fn normalize_account_state_options(",
        "/// Whether the storage phase deleted the account",
    );
    let scope = "\nimpl Account {\n    pub const fn new() -> Self {";
    let account = [
        "    const fn with_stuff(",
        "    pub fn try_freeze(",
        "    pub fn uninit_account(",
        "    pub fn uninit(",
        "    pub fn is_none(",
        "    pub fn is_uninit(",
        "    pub fn frozen_hash(",
        "    fn stuff(",
        "    fn stuff_mut(",
        "    pub fn delete(",
        "    pub fn create(",
        "    pub fn get_addr(",
        "    fn state(",
        "    pub fn state_init_mut(",
        "    pub fn status(",
        "    pub fn set_due_payment(",
        "    pub fn due_payment(",
        "    pub fn last_paid(",
        "    pub fn set_last_paid(",
        "    pub fn storage_info(",
        "    pub fn set_balance(",
        "    pub fn set_last_tr_time(",
    ]
    .map(|start| method(accounts, scope, start))
    .concat();
    let address =
        method(accounts, "\nimpl Account {\n    pub fn set_addr(", "    pub fn set_addr(");
    let inner = ["    pub fn state_init_mut(", "    pub fn storage_info("]
        .map(|start| method(accounts, "\nimpl AccountStuff {", start))
        .concat();
    let written = [
        "StorageUsed",
        "StorageExtraInfo",
        "StorageInfo",
        "AccountStorage",
        "AccountState",
        "Account",
    ]
    .map(|name| item(accounts, &format!("\nimpl Serializable for {name} {{")))
    .concat();
    let state = ["TickTock", "StateInit"]
        .map(|name| item(messages, &format!("\nimpl Serializable for {name} {{")))
        .concat();
    let option = item(options, "\nimpl<T: Serializable> Serializable for Option<T> {");
    format!(
        "{settled}\n{options_left_out}\n{written}{state}{option}\
         impl AccountStuff {{\n{inner}}}\nimpl Account {{\n{account}{address}}}\n\
         impl Node {{\n    fn end(&self, account: &mut Account, acc_balance: CurrencyCollection, account_address: MsgAddressInt,\n\
         account_id: SliceData, last_paid: u32, description: &Description, out_msgs: Vec<()>, lt: u64,\n\
         mut tr: Transaction) -> Result<Transaction> {{\n{end}        Ok(tr)\n    }}\n}}\n"
    )
}

fn main() {
    let phases = read("../../executor/src/transaction_executor.rs");
    let ordinary = read("../../executor/src/ordinary_transaction.rs");
    let prices = read("../../block/src/config_params.rs");
    let messages = read("../../block/src/messages.rs");
    let options = read("../../block/src/lib.rs");
    let accounts = read("../../block/src/accounts.rs");
    let types = read("../../block/src/types.rs");

    let storage = part(
        &phases,
        "    fn storage_phase(\n",
        "    /// Implementation of transaction's credit phase.",
    );
    let credit = part(
        &phases,
        "    fn credit_phase(\n",
        "    /// Implementation of transaction's computing",
    );
    let fine = part(
        &phases,
        "fn finish_action_phase_with_fine(",
        "#[cfg(debug_assertions)]\nfn check_vm_init_params",
    );
    // From where no action is left.
    let done = part(
        &phases,
        "        //calc new account balance\n",
        "    /// Implementation of transaction's bounce phase.",
    );
    let destroyed = part(
        &phases,
        "pub(crate) fn deleted_for_debt(",
        "/// The status a transaction leaves. An account frozen",
    );
    // The bounce from where the price of the message is known.
    let bounce = part(
        &phases,
        "        let fwd_mine_fees = fwd_prices.mine_fee_checked(&fwd_full_fees)?;\n        let fwd_fees =",
        "    fn add_messages(",
    );
    let first = part(
        &ordinary,
        "        if description.credit_first && !is_ext_msg {",
        "        let config_params = self.config.raw_config().clone();",
    );
    // An account that was not there and that the message brings into being.
    let birth = part(
        &ordinary,
        "        log::debug!(target: \"executor\", \"compute_phase\");\n",
        "        let mut smc_info = SmartContractInfo {",
    );
    // What the bounce puts back, and what an action phase that fails puts back.
    let old =
        part(&ordinary, "        let mut original_acc_balance = ", "        let is_special =\n");
    let value = part(
        &phases,
        "        let msg_balance_before_actions = ",
        "        let mut bounce = false;\n",
    );
    let absent = "        let was_not_exist = account.is_none();\n";
    assert_eq!(ordinary.matches(absent).count(), 1, "what counts as not there");
    // An external message from where it is counted and within its limits.
    let import = part(
        &ordinary,
        "            if !is_special {\n                incoming_storage_stats = ",
        "        if let Some(burning_cfg) = self.config.burning_config() {",
    );
    let second = part(
        &ordinary,
        "        let mut out_msgs = vec![];",
        "        if account.is_uninit() && acc_balance.is_zero()? {",
    );
    // The proofs hold the flag to the rules; here it has to be what the compute phase is told.
    let told = "            is_special,\n            was_deleted_or_frozen,\n            &params,\n        ) {\n            Ok((compute_ph, ";
    assert_eq!(ordinary.matches(told).count(), 1, "the compute phase is told something else");
    // How amounts of all currencies are added, taken off and compared with nothing.
    let scope = "\nimpl CurrencyCollection {\n    pub fn get_other(";
    let nothing = method(&types, scope, "    pub fn is_zero(");
    // The last of them.
    let credited = part(
        &types,
        "    pub fn add_with_transient_coins(",
        "}\n\n/// Which encodings of an extra-currency value",
    );
    let sums = item(&types, "\nimpl AddSub for CurrencyCollection {");
    let environment = read("src/ordinary.in");
    let (before, rest) = environment.split_once("// FIRST\n").unwrap();
    let (compute, after) = rest.split_once("// SECOND\n").unwrap();
    let (after, heads) = after.split_once("// ACTIONS\n").unwrap();
    let (done_head, bounce_head) = heads.split_once("// BOUNCE\n").unwrap();
    let done_head = done_head.replace("// VALUE\n", value);
    let node = format!(
        "{sums}impl CurrencyCollection {{\n{nothing}{credited}}}\n{fine}\n{destroyed}\nimpl Node {{\n{storage}\n{credit}\n{before}{old}{absent}        if is_ext_msg {{\n{import}{first}{birth}{compute}{second}{after}\
         {done_head}{done}{bounce_head}{bounce}}}\n"
    );

    let gas = method(&prices, "\nimpl GasLimitsPrices {", "    pub fn compute_gas_price(");
    let forward = method(&prices, "\nimpl MsgPrices {", "    pub fn compute_fwd_fees(");
    let sized = method(&prices, "\nimpl MsgForwardPrices {", "    pub fn calc_fwd_fee(");
    let share = method(&prices, "\nimpl MsgForwardPrices {", "    pub fn mine_fee_checked(");
    let fees = format!(
        "impl GasLimitsPrices {{\n{gas}}}\nimpl MsgPrices {{\n{forward}}}\n\
         impl MsgForwardPrices {{\n{sized}{share}}}\n"
    );
    let rent = part(&prices, "pub fn accrued_storage_fee(", "const STORAGE_PRICES_TAG: u8");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("node.rs"), node).unwrap();
    fs::write(out.join("fees.rs"), fees).unwrap();
    fs::write(out.join("returned.rs"), returned(&phases, &messages, &options)).unwrap();
    fs::write(out.join("rent.rs"), rent).unwrap();
    let kept = kept(&phases, &ordinary, &accounts, &messages, &options);
    fs::write(out.join("kept.rs"), kept).unwrap();
}
