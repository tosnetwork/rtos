// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! `docs/control-interface-matrix.md` must match the sources.
//!
//! - The control-query table lists the reference engine's 72 control queries.
//!   Its RTOS columns must equal the server's permission table, the TL schema,
//!   the console's imports and the queries the control client builds; every
//!   query RTOS serves needs exactly the reference's bits; and every query a
//!   tool sends is one the server serves.
//! - The lite table lists exactly the lite queries the control client builds,
//!   and the lite server routes each of them.
//! - Every JSON-RPC method in the doc is one the HTTP client sends.
//! - `Cargo.lock` resolves every package from the crates.io registry.

use std::collections::{BTreeMap, BTreeSet};

const DOC: &str = include_str!("../../../docs/control-interface-matrix.md");
const CONTROL: &str = include_str!("../network/control.rs");
const LITESERVER: &str = include_str!("../network/liteserver.rs");
const SCHEMA: &str = include_str!("../../../tl/rtos_api/tl/ton_api.tl");
const CONSOLE: &str = include_str!("../../bin/console.rs");
const CLIENT: &str = include_str!("../../../rtosctl/control-client/src/client_adnl.rs");
const HTTP_CLIENT: &str =
    include_str!("../../../rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs");
const LOCK: &str = include_str!("../../../Cargo.lock");

/// The number of control queries the reference engine serves.
const REFERENCE_QUERIES: usize = 72;

#[derive(Clone)]
struct Sources {
    doc: String,
    control: String,
    liteserver: String,
    schema: String,
    console: String,
    client: String,
    http_client: String,
    lock: String,
}

impl Sources {
    fn tree() -> Self {
        Self {
            doc: DOC.into(),
            control: CONTROL.into(),
            liteserver: LITESERVER.into(),
            schema: SCHEMA.into(),
            console: CONSOLE.into(),
            client: CLIENT.into(),
            http_client: HTTP_CLIENT.into(),
            lock: LOCK.into(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Row {
    reference: String,
    schema: String,
    server: String,
    console: bool,
    rtosctl: bool,
}

fn between<'a>(text: &'a str, begin: &str, end: &str) -> &'a str {
    text.split(begin).nth(1).and_then(|rest| rest.split(end).next()).unwrap_or("")
}

fn cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(|cell| cell.trim().trim_matches('`').to_string())
        .collect()
}

fn table_rows(section: &str) -> Vec<Vec<String>> {
    section.lines().filter(|line| line.trim_start().starts_with('|')).skip(2).map(cells).collect()
}

fn control_rows(doc: &str) -> Result<BTreeMap<String, Row>, String> {
    let section = between(doc, "<!-- control-matrix:begin -->", "<!-- control-matrix:end -->");
    let mut rows = BTreeMap::new();
    for row in table_rows(section) {
        let [query, reference, schema, server, console, rtosctl] = row.as_slice() else {
            return Err(format!("malformed control row {row:?}"));
        };
        let Some(name) = query.strip_prefix("engine.validator.") else {
            return Err(format!("not a control query: {query}"));
        };
        let entry = Row {
            reference: reference.clone(),
            schema: schema.clone(),
            server: server.clone(),
            console: console == "yes",
            rtosctl: rtosctl == "yes",
        };
        if rows.insert(name.to_string(), entry).is_some() {
            return Err(format!("duplicate row {query}"));
        }
    }
    Ok(rows)
}

fn query_name(type_name: &str) -> String {
    let mut chars = type_name.chars();
    match chars.next() {
        Some(first) => first.to_ascii_lowercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

fn identifiers(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
        .collect()
}

/// The server's `table!(Type => BITS, ...)` entries.
fn server_table(control: &str) -> BTreeMap<String, String> {
    let body = between(control, "    table!(", ");");
    body.lines()
        .filter_map(|line| {
            let (name, bits) = line.split_once("=>")?;
            let bits = match bits.trim().trim_end_matches(',') {
                "VEP_DEFAULT" => "default",
                "VEP_MODIFY" => "modify",
                "VEP_UNSAFE" => "unsafe",
                _ => return None,
            };
            Some((query_name(name.trim()), bits.to_string()))
        })
        .collect()
}

fn schema_functions(schema: &str) -> BTreeSet<String> {
    schema
        .split("---functions---")
        .skip(1)
        .flat_map(|part| part.split("---types---").next().unwrap_or("").lines())
        .filter_map(|line| line.strip_prefix("engine.validator."))
        .filter_map(|rest| rest.split([' ', '#']).next())
        .map(str::to_string)
        .collect()
}

fn console_queries(console: &str) -> BTreeSet<String> {
    identifiers(between(console, "rpc::engine::validator::{", "}"))
        .into_iter()
        .filter(|name| *name != "ControlQuery")
        .map(query_name)
        .collect()
}

/// The text before the file's test module.
fn production(text: &str) -> &str {
    text.split("\n#[cfg(test)]\nmod ").next().unwrap_or(text)
}

/// Types named after `prefix` in production code, `Query` wrappers excluded.
fn built_types(text: &str, prefix: &str, wrapper: &str) -> BTreeSet<String> {
    production(text)
        .split(prefix)
        .skip(1)
        .filter_map(|rest| identifiers(rest).first().map(|name| name.to_string()))
        .filter(|name| name.starts_with(|c: char| c.is_ascii_uppercase()) && name != wrapper)
        .collect()
}

fn lite_routes(liteserver: &str) -> BTreeSet<String> {
    between(liteserver, "let answer = route!(query,", ");")
        .lines()
        .filter_map(|line| line.trim().strip_suffix("=>"))
        .map(|name| name.trim().to_string())
        .collect()
}

fn lite_rows(doc: &str) -> BTreeMap<String, String> {
    table_rows(between(doc, "<!-- control-lite:begin -->", "<!-- control-lite:end -->"))
        .into_iter()
        .filter_map(|row| {
            let name = row.first()?.strip_prefix("liteServer.")?;
            let mut chars = name.chars();
            let first = chars.next()?.to_ascii_uppercase();
            Some((format!("{first}{}", chars.as_str()), row.get(1)?.clone()))
        })
        .collect()
}

fn json_rpc_methods(doc: &str) -> BTreeSet<String> {
    let section = doc.split("## JSON-RPC methods").nth(1).unwrap_or("");
    table_rows(section)
        .into_iter()
        .filter_map(|row| row.first().cloned())
        .flat_map(|cell| {
            cell.split(',')
                .map(|name| name.trim().trim_matches('`').to_string())
                .collect::<Vec<_>>()
        })
        .filter(|name| !name.is_empty())
        .collect()
}

fn violations(sources: &Sources) -> Vec<String> {
    let mut out = Vec::new();
    let rows = match control_rows(&sources.doc) {
        Ok(rows) => rows,
        Err(error) => return vec![error],
    };
    if rows.len() != REFERENCE_QUERIES {
        out.push(format!("{} control rows, the reference serves {REFERENCE_QUERIES}", rows.len()));
    }
    let server = server_table(&sources.control);
    if server.is_empty() {
        out.push("server permission table not found".into());
    }
    let schema = schema_functions(&sources.schema);
    let console = console_queries(&sources.console);
    let client = built_types(&sources.client, "rpc::engine::validator::", "ControlQuery")
        .iter()
        .map(|name| query_name(name))
        .collect::<BTreeSet<_>>();
    for (name, row) in &rows {
        let served = server.get(name).map(String::as_str).unwrap_or("unsupported");
        if row.server != served {
            out.push(format!("{name}: doc says server {}, table says {served}", row.server));
        }
        if served != "unsupported" && served != row.reference {
            out.push(format!("{name}: RTOS needs {served}, the reference needs {}", row.reference));
        }
        let known = if schema.contains(name) { "known" } else { "unknown" };
        if row.schema != known {
            out.push(format!("{name}: doc says schema {}, schema is {known}", row.schema));
        }
        if row.console != console.contains(name) {
            out.push(format!("{name}: console column disagrees with console.rs"));
        }
        if row.rtosctl != client.contains(name) {
            out.push(format!("{name}: rtosctl column disagrees with the control client"));
        }
        if (row.console || row.rtosctl) && served == "unsupported" {
            out.push(format!("{name}: a tool sends a query the server does not serve"));
        }
    }
    for name in server.keys().chain(console.iter()).chain(client.iter()) {
        if !rows.contains_key(name) {
            out.push(format!("{name}: used in RTOS but missing from the matrix"));
        }
    }
    for name in console.iter().chain(client.iter()) {
        if !server.contains_key(name) {
            out.push(format!("{name}: sent by a tool but not served by the RTOS server"));
        }
    }
    let lite = lite_rows(&sources.doc);
    let built = built_types(&sources.client, "rpc::lite_server::", "Query");
    let routes = lite_routes(&sources.liteserver);
    if routes.is_empty() {
        out.push("lite server route table not found".into());
    }
    if lite.keys().cloned().collect::<BTreeSet<_>>() != built {
        out.push(format!("lite table {:?} differs from the client's {built:?}", lite.keys()));
    }
    for (name, served) in &lite {
        let routed = routes.contains(name);
        if served != "yes" || !routed {
            out.push(format!("lite query {name}: doc says {served}, routed {routed}"));
        }
    }
    let methods = json_rpc_methods(&sources.doc);
    if methods.is_empty() {
        out.push("JSON-RPC method table not found".into());
    }
    for method in &methods {
        if !production(&sources.http_client).contains(&format!("\"{method}\"")) {
            out.push(format!("JSON-RPC method {method} is not sent by the HTTP client"));
        }
    }
    let packages = sources.lock.matches("[[package]]").count();
    if packages < 100 {
        out.push(format!("Cargo.lock lists only {packages} packages"));
    }
    for line in sources.lock.lines().filter(|line| line.starts_with("source = ")) {
        if line != "source = \"registry+https://github.com/rust-lang/crates.io-index\"" {
            out.push(format!("Cargo.lock source outside the registry: {line}"));
        }
    }
    out
}

#[test]
fn control_interface_matrix_matches_the_sources() {
    let problems = violations(&Sources::tree());
    assert!(problems.is_empty(), "control interface matrix:\n{}", problems.join("\n"));
}

#[test]
fn matrix_parsers_see_the_whole_tree() {
    let sources = Sources::tree();
    assert_eq!(server_table(&sources.control).len(), 28);
    assert!(console_queries(&sources.console).len() >= 20);
    assert!(built_types(&sources.client, "rpc::engine::validator::", "ControlQuery").len() >= 10);
    assert!(built_types(&sources.client, "rpc::lite_server::", "Query").len() >= 7);
    assert!(lite_routes(&sources.liteserver).len() >= 30);
    assert!(schema_functions(&sources.schema).len() >= 60);
}

/// Red control: a served query whose bits differ from the reference.
#[test]
fn matrix_catches_a_weakened_permission() {
    let mut sources = Sources::tree();
    let mutated = sources.control.replacen("Sign => VEP_UNSAFE", "Sign => VEP_DEFAULT", 1);
    assert_ne!(mutated, sources.control);
    sources.control = mutated;
    let problems = violations(&sources);
    assert!(problems.iter().any(|p| p.starts_with("sign: doc says server unsafe")), "{problems:?}");
}

/// Red control: a tool that sends a query the server refuses.
#[test]
fn matrix_catches_a_tool_query_the_server_refuses() {
    let mut sources = Sources::tree();
    sources.client = sources.client.replacen(
        "ton::rpc::engine::validator::GetConfig.into_tl_object()",
        "ton::rpc::engine::validator::AddDhtId::default().into_tl_object()",
        1,
    );
    let problems = violations(&sources);
    assert!(
        problems.iter().any(|p| p.contains("addDhtId: sent by a tool but not served")),
        "{problems:?}"
    );
}

/// Red control: a git-sourced dependency in the lock file.
#[test]
fn matrix_catches_a_git_dependency() {
    let mut sources = Sources::tree();
    sources.lock.push_str(
        "\n[[package]]\nname = \"transport\"\nversion = \"0.1.0\"\n\
         source = \"git+https://example.invalid/transport.git?branch=main#0000000\"\n",
    );
    let problems = violations(&sources);
    assert!(problems.iter().any(|p| p.contains("outside the registry")), "{problems:?}");
}
