// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Talks to a running `tencoind` through the very code `tencoin-cli` uses (`rpc::cli::run_cli`), so address / credential discovery
//! (`tencoin.conf`, cookie, user / password, token) is the CLI's, not a second copy.

use crate::rpc::cli::{run_cli, CliEnv};
use crate::rpc::json::{dumps, loads, JsonValue};
use crate::wallet::payload::{textfmt, rust_str};

/// A failed call: JSON-RPC style code (when the node answered) and the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallError {
    pub code: Option<i64>,
    pub message: String,
}

/// One node.
#[derive(Debug, Clone, Default)]
pub struct RpcClient {
    /// `-datadir=` of the node (default: the CLI's).
    pub datadir: Option<String>,
    pub env: CliEnv,
    /// Explicit `-rpcport=` / credentials of a node this process runs (see `RunningNode::client_args`); empty = discover them on disk.
    pub extra: Vec<String>,
}

impl RpcClient {
    #[must_use]
    pub fn new(datadir: Option<String>) -> Self {
        Self { datadir, env: CliEnv::from_process(), extra: Vec::new() }
    }

    /// A client of the node running in this process: its data directory, its real port and its live credentials. No token file
    /// is read and nothing can be out of date, so the window never answers "invalid token" for its own node.
    #[must_use]
    pub fn for_node(node: &crate::node::daemon::RunningNode) -> Self {
        Self { datadir: Some(node.data_dir.display().to_string()), env: CliEnv::from_process(), extra: node.client_args.clone() }
    }

    fn base_args(&self) -> Vec<String> {
        let mut v: Vec<String> = self.datadir.iter().map(|d| format!("-datadir={d}")).collect();
        v.extend(self.extra.iter().cloned());
        v
    }

    /// `method` with named parameters (`{name: value}`; strings are passed as they are, everything else as JSON).
    ///
    /// # Errors
    /// [`CallError`] when the node cannot be reached or answers with an error.
    pub fn call_named(&self, method: &str, params: &JsonValue) -> Result<JsonValue, CallError> {
        let mut argv = self.base_args();
        argv.push("-named".to_owned());
        argv.push(method.to_owned());
        if let JsonValue::Dict(pairs) = params {
            for (k, v) in pairs {
                let text = match v {
                    JsonValue::Str(s) => rust_str(s),
                    other => dumps(other, None).unwrap_or_default(),
                };
                argv.push(format!("{}={text}", rust_str(k)));
            }
        }
        self.run(&argv)
    }

    /// `method` with the words typed after it.
    ///
    /// # Errors
    /// As [`Self::call_named`].
    pub fn call_words(&self, method: &str, words: &[String]) -> Result<JsonValue, CallError> {
        let mut argv = self.base_args();
        argv.push(method.to_owned());
        argv.extend(words.iter().cloned());
        self.run(&argv)
    }

    /// No parameters.
    ///
    /// # Errors
    /// As [`Self::call_named`].
    pub fn call(&self, method: &str) -> Result<JsonValue, CallError> {
        self.call_words(method, &[])
    }

    fn run(&self, argv: &[String]) -> Result<JsonValue, CallError> {
        let out = run_cli(argv, &self.env, &mut String::new);
        if out.code != 0 {
            let text = if out.stderr.trim().is_empty() { out.stdout.clone() } else { out.stderr.clone() };
            let message = text.trim().trim_start_matches("error: ").to_owned();
            return Err(CallError { code: parse_code(&message), message });
        }
        let body = out.stdout.trim_end_matches(['\n', '\r']);
        Ok(loads(body).unwrap_or_else(|_| JsonValue::Str(textfmt(body))))
    }

    /// True when the node answers `getblockcount`.
    #[must_use]
    pub fn is_up(&self) -> bool {
        self.call("getblockcount").is_ok()
    }
}

/// `error code: -32601\nerror message:\n...` -> -32601 (the CLI's error layout).
fn parse_code(message: &str) -> Option<i64> {
    let rest = message.strip_prefix("error code:")?;
    rest.split_whitespace().next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_of_error_text() {
        assert_eq!(parse_code("error code: -32601\nerror message:\nMethod not found"), Some(-32601));
        assert_eq!(parse_code("could not connect"), None);
    }
}
