// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Secret input and output: `docs/key-material.md` must match the sources.
//!
//! - Every production call that builds a key from private material has a row
//!   in the key-loading table, so each way a secret enters a process is named.
//! - Every command-line argument whose name says it concerns a secret has a
//!   row, and none of the arguments that used to carry one on the command line
//!   is accepted again. Programs that read `std::env::args` themselves are
//!   listed with what they take.
//! - A production line that reads private key bytes and prints or encodes
//!   them nearby is an explicit, recorded output or it is refused.
//! - A derived `Debug` on a struct with a secret-named field is recorded with
//!   the reason it prints no secret.
//! - The `Debug` and `Display` output of every secret-bearing value holds none
//!   of the secret's bytes in any common encoding, and the types that hold a
//!   consensus, network or vault secret implement neither trait at all.

use crate::merkle_consumer_ledger_tests::{production_lines, source_files, workspace_root};
use std::collections::BTreeSet;

const RECORD: &str = include_str!("../../../docs/key-material.md");

/// Calls that build a key from private bytes, seeds or a key file.
const KEY_LOADERS: &[&str] = &[
    "from_private_key(",
    "from_private_key_json(",
    "from_private_key_with_json(",
    "from_expanded_key(",
    "load_consensus_key(",
    "from_seed(",
    "from_seed_for_suite(",
    "import_consensus_key_file(",
    "write_consensus_key_seed(",
    "from_raw_data(",
    "new_raw(",
    "from_protected_data(",
    "from_key_material(",
    "new_symmetric_key(",
    "secret_from_raw(",
];

/// Words that mark an argument as concerning a secret.
const SECRET_WORDS: &[&str] = &[
    "private",
    "secret",
    "seed",
    "pvt",
    "password",
    "passwd",
    "passphrase",
    "token",
    "mnemonic",
    "master",
    "key",
    "apikey",
    "credential",
    "credentials",
    "jwt",
];

/// Arguments that carried a secret on the command line and must never be
/// accepted again, with the source file that defined them.
const REFUSED_ARGUMENTS: &[(&str, &str)] = &[
    ("rtos/bin/crypto.rs", "key"),
    ("rtos/bin/crypto.rs", "secret"),
    ("rtosctl/commands/src/commands/rtosctl/key_cmd.rs", "private-key"),
    ("rtosctl/commands/src/commands/rtosctl/automation_cmd.rs", "token"),
    ("rtosctl/commands/src/commands/rtosctl/config_cmd.rs", "token"),
    ("rtosctl/commands/src/commands/rtosctl/service_api_cmd.rs", "token"),
    ("rtosctl/commands/src/commands/rtosctl/vote_cmd.rs", "token"),
    ("rtosctl/commands/src/commands/rtosctl/config_ton_http_api_cmd.rs", "api-key"),
];

/// Reads of private key bytes, and outputs or encodings that could carry them.
const SECRET_READS: &[&str] =
    &[".exp_key()", ".pvt_key()", ".private_key()", ".expanded_key()", ".unsecure()"];
const OUTPUTS: &[&str] = &[
    "log::",
    "tracing::",
    "trace!(",
    "debug!(",
    "info!(",
    "warn!(",
    "error!(",
    "println!(",
    "eprintln!(",
    "print!(",
    "eprint!(",
    "hex::encode(",
    "base64_encode(",
    "base64::encode(",
    "to_hex_string(",
];
/// Lines after a secret read in which an output counts as printing it.
const OUTPUT_WINDOW: usize = 8;

fn is_generated_or_tool(relative: &str) -> bool {
    relative.split('/').any(|part| part == "fuzz")
}

fn production_sources() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut files = Vec::new();
    source_files(&root, &root, &mut files);
    files.sort();
    files
        .into_iter()
        .filter(|(relative, _)| !is_generated_or_tool(relative))
        .filter_map(|(relative, path)| {
            std::fs::read_to_string(path).ok().map(|text| (relative, text))
        })
        .collect()
}

fn code(line: &str) -> &str {
    line.split("//").next().unwrap_or("")
}

/// Rows of the table between `<!-- name:begin -->` and `<!-- name:end -->`:
/// the backticked values of the first `columns` cells of each row.
fn table(name: &str, columns: usize) -> BTreeSet<Vec<String>> {
    let begin = format!("<!-- {name}:begin -->");
    let end = format!("<!-- {name}:end -->");
    let start = RECORD.find(&begin).unwrap_or_else(|| panic!("{begin} missing"));
    let stop = RECORD[start..].find(&end).unwrap_or_else(|| panic!("{end} missing")) + start;
    RECORD[start + begin.len()..stop]
        .lines()
        .filter(|line| line.starts_with("| `"))
        .map(|line| {
            line.split('|')
                .skip(1)
                .take(columns)
                .map(|cell| cell.trim().trim_matches('`').to_string())
                .collect()
        })
        .collect()
}

fn single(name: &str) -> BTreeSet<String> {
    table(name, 1).into_iter().filter_map(|row| row.into_iter().next()).collect()
}

fn defines_fn(code: &str, call: &str) -> bool {
    code.contains(&format!("fn {}", call.trim_end_matches('(')))
}

fn key_loading_files(sources: &[(String, String)]) -> BTreeSet<String> {
    sources
        .iter()
        .filter(|(_, text)| {
            production_lines(text).into_iter().any(|line| {
                let code = code(line);
                KEY_LOADERS.iter().any(|call| code.contains(call) && !defines_fn(code, call))
            })
        })
        .map(|(relative, _)| relative.clone())
        .collect()
}

/// Every clap argument in the production sources: (file, argument name).
/// A derive argument is named by its `long` or, without one, by its field; a
/// builder argument by its `.long(..)` or, without one, by its id.
fn clap_arguments(sources: &[(String, String)]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for (relative, text) in sources {
        let text = production_lines(text).join("\n");
        let mut rest = text.as_str();
        while let Some(at) = rest.find("#[arg(") {
            let after = &rest[at + "#[arg(".len()..];
            let mut depth = 1usize;
            let mut end = after.len();
            for (index, ch) in after.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = index;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let attribute = &after[..end];
            let tail = &after[end..];
            let field = tail
                .lines()
                .skip(1)
                .map(str::trim)
                .find(|line| !line.is_empty() && !line.starts_with("#[") && !line.starts_with("//"))
                .and_then(|line| line.split(':').next())
                .map(|name| {
                    name.trim().trim_start_matches("pub(crate) ").trim_start_matches("pub ")
                })
                .unwrap_or("")
                .to_string();
            let long = attribute.split(',').map(str::trim).find_map(|part| {
                let value = part.strip_prefix("long")?.trim_start();
                let value = value.strip_prefix('=')?.trim();
                Some(value.trim_matches('"').to_string())
            });
            let bare_long = attribute.split(',').map(str::trim).any(|part| part == "long");
            let name = match long {
                Some(long) => long,
                None if bare_long => field.replace('_', "-"),
                None => field,
            };
            found.push((relative.clone(), name));
            rest = tail;
        }
        let mut rest = text.as_str();
        while let Some(at) = rest.find("Arg::new(\"") {
            let after = &rest[at + "Arg::new(\"".len()..];
            let id = after.split('"').next().unwrap_or("").to_string();
            let scope = after.find("Arg::new(").map_or(after, |next| &after[..next]);
            let long = scope
                .find(".long(\"")
                .map(|start| scope[start + ".long(\"".len()..].split('"').next().unwrap_or(""))
                .map(str::to_string);
            found.push((relative.clone(), long.unwrap_or(id)));
            rest = after;
        }
    }
    found
}

fn concerns_secret(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.split(['-', '_']).any(|word| SECRET_WORDS.contains(&word))
        || lower.replace(['-', '_'], "").contains("apikey")
}

fn argv_parsers(sources: &[(String, String)]) -> BTreeSet<String> {
    sources
        .iter()
        .filter(|(_, text)| {
            production_lines(text).into_iter().any(|line| {
                let code = code(line);
                code.contains("env::args()") || code.contains("env::args_os()")
            })
        })
        .map(|(relative, _)| relative.clone())
        .collect()
}

fn secret_outputs(sources: &[(String, String)]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (relative, text) in sources {
        let lines = production_lines(text);
        for (index, line) in lines.iter().enumerate() {
            if !SECRET_READS.iter().any(|read| code(line).contains(read)) {
                continue;
            }
            let window = lines[index..lines.len().min(index + OUTPUT_WINDOW)]
                .iter()
                .map(|line| code(line))
                .collect::<Vec<_>>()
                .join(" ");
            if OUTPUTS.iter().any(|output| window.contains(output)) {
                found.insert(relative.clone());
            }
        }
    }
    found
}

/// Structs that derive `Debug` and have a field whose name says it holds a
/// secret: (type, file).
fn debug_secret_fields(sources: &[(String, String)]) -> BTreeSet<Vec<String>> {
    let secret_field = |name: &str| {
        let lower = name.to_ascii_lowercase();
        ["pvt", "private", "secret", "seed", "master_key", "password", "exp_key", "mnemonic"]
            .iter()
            .any(|word| lower.contains(word))
            && !["_id", "_name", "_hash", "_path", "_file", "_len", "public"]
                .iter()
                .any(|suffix| lower.contains(suffix))
            && !lower.starts_with("rand_seed")
            && !lower.starts_with("deterministic_seed")
    };
    let mut found = BTreeSet::new();
    for (relative, text) in sources {
        let lines = production_lines(text);
        let mut derive_debug = false;
        let mut current: Option<String> = None;
        for line in lines {
            let code = code(line).trim();
            if code.starts_with("#[derive(") {
                derive_debug = code.contains("Debug");
                continue;
            }
            if code.starts_with("#[") || code.is_empty() {
                continue;
            }
            if let Some(name) = current.as_ref() {
                if code.starts_with('}') {
                    current = None;
                    continue;
                }
                let field = code
                    .trim_start_matches("pub(crate) ")
                    .trim_start_matches("pub ")
                    .split(':')
                    .next()
                    .unwrap_or("");
                if code.contains(':') && secret_field(field) {
                    found.insert(vec![name.clone(), relative.clone()]);
                }
                continue;
            }
            let declaration = code
                .trim_start_matches("pub(crate) ")
                .trim_start_matches("pub(super) ")
                .trim_start_matches("pub ");
            if let Some(rest) = declaration.strip_prefix("struct ") {
                let name: String =
                    rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                if derive_debug && code.ends_with('{') {
                    current = Some(name);
                }
            }
            derive_debug = false;
        }
    }
    found
}

#[test]
fn every_key_loading_call_site_is_recorded() {
    let sources = production_sources();
    let found = key_loading_files(&sources);
    let recorded = single("key-loaders");
    assert_eq!(
        found.difference(&recorded).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "key-loading call sites missing from docs/key-material.md"
    );
    assert_eq!(
        recorded.difference(&found).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "docs/key-material.md lists files that load no key"
    );
}

#[test]
fn secret_arguments_are_recorded_and_retired_flags_stay_refused() {
    let sources = production_sources();
    let arguments = clap_arguments(&sources);
    assert!(arguments.len() > 100, "the argument scan found only {}", arguments.len());
    let found: BTreeSet<Vec<String>> = arguments
        .iter()
        .filter(|(_, name)| concerns_secret(name))
        .map(|(file, name)| vec![file.clone(), name.clone()])
        .collect();
    let recorded = table("secret-args", 2);
    assert_eq!(
        found.difference(&recorded).collect::<Vec<_>>(),
        Vec::<&Vec<String>>::new(),
        "secret-named arguments missing from docs/key-material.md"
    );
    assert_eq!(
        recorded.difference(&found).collect::<Vec<_>>(),
        Vec::<&Vec<String>>::new(),
        "docs/key-material.md lists arguments that do not exist"
    );
    for (file, name) in REFUSED_ARGUMENTS {
        assert!(
            !arguments.iter().any(|(f, n)| f == file && n == name),
            "{file} accepts --{name} again, which carries a secret on the command line"
        );
    }
    let parsers = argv_parsers(&sources);
    assert_eq!(parsers, single("argv-parsers"), "programs that parse std::env::args");
}

#[test]
fn secret_bytes_are_printed_only_by_recorded_explicit_outputs() {
    let sources = production_sources();
    assert_eq!(secret_outputs(&sources), single("secret-outputs"));
}

#[test]
fn derived_debug_on_secret_fields_is_recorded() {
    let sources = production_sources();
    assert_eq!(debug_secret_fields(&sources), table("debug-secret-fields", 2));
}

/// The scans find what they are meant to find.
#[test]
fn secret_io_scans_detect_each_violation() {
    let file = |text: &str| vec![("x/src/lib.rs".to_string(), text.to_string())];
    let arguments = clap_arguments(&file(
        "#[derive(clap::Args)]\nstruct A {\n    #[arg(short = 'k', long = \"private-key\")]\n    \
         private_key: String,\n    #[arg(long)]\n    api_token: Option<String>,\n    \
         #[arg(required = true)]\n    seed: String,\n}\nfn b() { clap::Arg::new(\"secret\").long(\"pass\"); \
         clap::Arg::new(\"master\"); }\n",
    ));
    let names: Vec<&str> = arguments.iter().map(|(_, name)| name.as_str()).collect();
    assert_eq!(names, ["private-key", "api-token", "seed", "pass", "master"]);
    assert!(concerns_secret("private-key") && concerns_secret("api-token"));
    assert!(concerns_secret("seed") && concerns_secret("master") && concerns_secret("API_KEY"));
    assert!(!concerns_secret("pass") && !concerns_secret("addr"));
    assert_eq!(key_loading_files(&file("fn a() { factory.from_private_key(&seed) }\n")).len(), 1);
    assert!(key_loading_files(&file("pub fn from_private_key(x: &[u8]) {}\n")).is_empty());
    assert_eq!(
        secret_outputs(&file(
            "fn a() {\n    let k = key.exp_key()?;\n    let g = k.lock()?;\n    \
             log::debug!(\"{}\", hex::encode(g.as_ref()));\n}\n"
        ))
        .len(),
        1
    );
    assert!(secret_outputs(&file("fn a() { let k = key.pvt_key()?; quic.add(k); }\n")).is_empty());
    assert_eq!(
        debug_secret_fields(&file(
            "#[derive(Debug, Clone)]\npub struct Holder {\n    pub pvt_key: String,\n}\n"
        )),
        [vec!["Holder".to_string(), "x/src/lib.rs".to_string()]].into_iter().collect()
    );
    assert!(debug_secret_fields(&file(
        "#[derive(Clone)]\npub struct Holder {\n    pub pvt_key: String,\n}\n"
    ))
    .is_empty());
    assert_eq!(argv_parsers(&file("fn main() { let a = std::env::args(); }\n")).len(), 1);
    // Test items are not production code.
    assert!(key_loading_files(&file(
        "#[cfg(test)]\nmod tests {\n    fn a() { f.from_private_key(&s) }\n}\n"
    ))
    .is_empty());
}

/// A public fixture secret: the hash of a fixed public label.
fn fixture_secret() -> [u8; 32] {
    rtos_block::sha256_digest(b"rtos public fixture: secret input/output guard")
}

/// `text` holds none of `secret`'s bytes in hex, base64, a byte list or text.
fn assert_holds_no_secret(text: &str, secret: &[u8], what: &str) {
    let mut forms = vec![
        hex::encode(secret),
        hex::encode_upper(secret),
        rtos_block::base64_encode(secret),
        rtos_block::base64_encode(secret).trim_end_matches('=').to_string(),
        format!("{:?}", secret).trim_end_matches(']').to_string(),
        format!("{:?}", &secret[..8]).trim_end_matches(']').to_string(),
    ];
    // Any 8-byte window in hex catches partial prints.
    forms.extend(secret.windows(8).map(hex::encode));
    if let Ok(text_form) = std::str::from_utf8(secret) {
        forms.push(text_form.to_string());
    }
    for form in forms {
        assert!(!text.contains(&form), "{what} prints the secret as {form}: {text}");
    }
}

#[test]
fn secret_bearing_values_never_format_their_bytes() {
    use rtos_api::ton::{self, pk::privatekey as pk};
    let secret = fixture_secret();
    let key = rtos_block::UInt256::from(secret);
    let checks: Vec<(&str, String)> = {
        let ed25519 = ton::PrivateKey::Pk_Ed25519(pk::Ed25519 { key: key.clone() });
        let aes = ton::PrivateKey::Pk_Aes(pk::Aes { key: key.clone() });
        let unenc = ton::PrivateKey::Pk_Unenc(pk::Unenc { data: secret.to_vec() });
        let import = ton::rpc::engine::validator::ImportPrivateKey { key: ed25519.clone() };
        // The control server logs the object it decoded from the wire.
        let object =
            rtos_api::deserialize_boxed(rtos_api::serialize_boxed(&import).unwrap()).unwrap();
        let proxy =
            ton::adnl::proxy::proxy::Fast { id: key.clone(), shared_secret: secret.to_vec() };
        let proxy_hash = ton::adnl::proxytofasthash::ProxyToFastHash {
            ip: 1,
            port: 2,
            date: 3,
            data_hash: key.clone(),
            shared_secret: key.clone(),
        };
        vec![
            ("pk.ed25519", format!("{ed25519:?}")),
            ("pk.aes", format!("{aes:?}")),
            ("pk.unenc", format!("{unenc:?}")),
            ("engine.validator.importPrivateKey", format!("{import:?}")),
            ("control query object", format!("{object:?}")),
            ("adnl.proxy.fast", format!("{proxy:?}")),
            ("adnl.proxyToFastHash", format!("{proxy_hash:?}")),
        ]
    };
    for (what, text) in &checks {
        assert_holds_no_secret(text, &secret, what);
        assert!(text.contains("<redacted>"), "{what}: {text}");
    }

    let vault_secret = || {
        let crypto = secrets_vault::vault_block::BlockCryptoFactory {};
        let crypto = secrets_vault::crypto::factory::CryptoFactory::new_crypto(&crypto).unwrap();
        let secret_id: secrets_vault::types::secret_id::SecretId = "guard-fixture".into();
        let metadata = secrets_vault::types::metadata::Metadata::new(
            Some(&secret_id),
            secrets_vault::types::algorithm::Algorithm::Ed25519,
            true,
        );
        secrets_vault::types::secret::SecretInMemoryFactory::from_raw_data(
            &secret,
            secrets_vault::types::secret::SecretDataType::Ed25519PvtKey,
            metadata,
            crypto,
        )
        .unwrap()
    };
    let key_option = rtos_block::KeyOption::id(
        &*secrets_vault::vault_block::get_key_option_factory().from_private_key(&secret).unwrap(),
    )
    .clone();
    let vault_key =
        secrets_vault::vault_block::VaultKeyOption::new(key_option, vault_secret()).unwrap();
    let ring_key =
        secrets_vault::vault_block::get_key_option_factory().from_private_key(&secret).unwrap();
    let protected =
        <secrets_vault::memory::protected_memory::ProtectedMemory as rtos_block::SecretBytes>::from_slice(
            &secret,
        )
        .unwrap();
    let exported = crate::config::ExportedKey { id: [7; 32], secret: secret.to_vec() };
    let vault_secret = vault_secret();
    for (what, text) in [
        ("vault Secret Debug", format!("{vault_secret:?}")),
        ("vault Secret Display", format!("{vault_secret}")),
        ("VaultKeyOption", format!("{vault_key:?}")),
        ("key ring KeyOption", format!("{ring_key:?}")),
        ("ProtectedMemory", format!("{protected:?}")),
        ("ExportedKey", format!("{exported:?}")),
    ] {
        assert_holds_no_secret(&text, &secret, what);
    }

    // The red control: the guard sees a value that does print the secret.
    let leaked = std::panic::catch_unwind(|| {
        assert_holds_no_secret(&format!("{:?}", key), &fixture_secret(), "raw UInt256")
    });
    assert!(leaked.is_err(), "the guard must refuse a printed secret");
}

/// `DebugProbe::<T>::DEBUG` is true exactly when `T` implements `Debug`: the
/// inherent constant applies only then, and the trait default otherwise.
/// `DisplayProbe` does the same for `Display`.
trait NoFormatting {
    const DEBUG: bool = false;
    const DISPLAY: bool = false;
}
struct DebugProbe<T: ?Sized>(std::marker::PhantomData<T>);
impl<T: ?Sized> NoFormatting for DebugProbe<T> {}
impl<T: ?Sized + std::fmt::Debug> DebugProbe<T> {
    const DEBUG: bool = true;
}
struct DisplayProbe<T: ?Sized>(std::marker::PhantomData<T>);
impl<T: ?Sized> NoFormatting for DisplayProbe<T> {}
impl<T: ?Sized + std::fmt::Display> DisplayProbe<T> {
    const DISPLAY: bool = true;
}

macro_rules! formats {
    ($t:ty) => {
        (stringify!($t), DebugProbe::<$t>::DEBUG, DisplayProbe::<$t>::DISPLAY)
    };
}

#[test]
fn secret_holders_implement_neither_debug_nor_display() {
    // The probe itself: a formatting type is seen as one.
    let probes = [DebugProbe::<rtos_block::UInt256>::DEBUG, DisplayProbe::<String>::DISPLAY];
    assert_eq!(probes, [true, true], "the probes see formatting types");
    for (name, debug, display) in [
        formats!(rtos_pq_consensus::ConsensusKeyStore),
        formats!(rtos_pq_consensus::HeldKey),
        formats!(rtos_pq_consensus::PqConsensusCustody),
        formats!(simplex::SessionSigner),
        formats!(adnl::wire_keys::NetworkPrivateKey),
        formats!(secrets_vault::crypto::master_key::MasterKey),
        formats!(secrets_vault::crypto::key_material::KeyMaterial),
    ] {
        assert!(!debug && !display, "{name} implements Debug or Display");
    }
}
