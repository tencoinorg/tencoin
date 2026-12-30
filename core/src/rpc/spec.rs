// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use super::spec_table::{CATEGORIES, SPECS};
use crate::consensus::address::is_text_space;

/// Parameter types understood by the CLI converter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PType {
    Str,
    Int,
    Float,
    Bool,
    Json,
    Verbosity,
    StrList,
}

impl PType {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Str => "str",
            Self::Int => "int",
            Self::Float => "float",
            Self::Bool => "bool",
            Self::Json => "json",
            Self::Verbosity => "verbosity",
            Self::StrList => "strlist",
        }
    }
}

/// A default value of a parameter.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Dflt {
    Int(i64),
    Float(f64),
    Str(&'static str),
    Bool(bool),
}

/// One parameter of an RPC method.
#[derive(Debug, Clone, Copy)]
pub struct Param {
    pub name: &'static str,
    pub ptype: PType,
    pub required: bool,
    pub default: Option<Dflt>,
    pub desc: &'static str,
    pub aliases: &'static [&'static str],
}

/// One RPC method.
#[derive(Debug, Clone, Copy)]
pub struct Method {
    pub name: &'static str,
    pub category: &'static str,
    pub summary: &'static str,
    pub params: &'static [Param],
    /// At least one of these names must be given (each group).
    pub any_of: &'static [&'static [&'static str]],
    pub example: &'static str,
    /// The first positional is a block hash OR a height.
    pub hash_or_height: bool,
}

#[must_use]
pub fn get_spec(method: &str) -> Option<&'static Method> {
    let low = method.to_lowercase();
    let name = low.trim_matches(is_text_space);
    SPECS.iter().find(|m| m.name == name)
}

/// All method names, sorted (`COMMAND_NAMES`).
#[must_use]
pub fn command_names() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = SPECS.iter().map(|m| m.name).collect();
    v.sort_unstable();
    v
}

fn fmt_default(d: Dflt) -> String {
    match d {
        Dflt::Bool(b) => if b { "true" } else { "false" }.to_string(),
        Dflt::Int(i) => i.to_string(),
        Dflt::Float(f) => float_from_str(f),
        Dflt::Str(s) => s.to_string(),
    }
}

/// `1.0` keeps its `.0`, exponents appear outside `1e-4 <= |x| < 1e16`). Values of the table are compared with the oracle.
pub(crate) fn float_from_str(f: f64) -> String {
    let abs = f.abs();
    if f == 0.0 || (1e-4..1e16).contains(&abs) {
        let s = format!("{f}");
        if s.contains('.') {
            s
        } else {
            format!("{s}.0")
        }
    } else {
        let s = format!("{f:e}");
        match s.split_once('e') {
            Some((m, e)) => {
                let exp: i32 = e.parse().unwrap_or(0);
                let m = m.strip_suffix(".0").unwrap_or(m);
                format!("{m}e{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs())
            }
            None => s,
        }
    }
}

/// `getblock "hash" ( verbosity )`.
#[must_use]
pub fn usage_line(spec: &Method) -> String {
    let in_any_of = |n: &str| spec.any_of.iter().any(|g| g.contains(&n));
    let mut required: Vec<&Param> = Vec::new();
    let mut optional: Vec<&Param> = Vec::new();
    for p in spec.params {
        if p.required || in_any_of(p.name) {
            required.push(p);
        } else {
            optional.push(p);
        }
    }
    let word = |p: &Param| {
        if p.ptype == PType::Str {
            format!("\"{}\"", p.name)
        } else {
            p.name.to_string()
        }
    };
    let mut parts: Vec<String> = vec![spec.name.to_string()];
    parts.extend(required.iter().map(|p| word(p)));
    if !optional.is_empty() {
        let inner: Vec<String> = optional.iter().map(|p| word(p)).collect();
        parts.push(format!("( {} )", inner.join(" ")));
    }
    parts.join(" ")
}

/// # Errors
/// An unknown command: `help: unknown command: <command>`.
pub fn format_help(command: Option<&str>) -> Result<String, String> {
    if let Some(c) = command.filter(|c| !c.is_empty()) {
        let Some(spec) = get_spec(c) else {
            return Err(format!("help: unknown command: {c}"));
        };
        let mut lines: Vec<String> =
            vec![usage_line(spec), String::new(), spec.summary.to_string()];
        if !spec.params.is_empty() {
            lines.push(String::new());
            lines.push("Arguments:".to_string());
            for (i, p) in spec.params.iter().enumerate() {
                let kind = if p.required { "required" } else { "optional" };
                let dflt = p
                    .default
                    .map_or(String::new(), |d| format!(", default={}", fmt_default(d)));
                let line = format!(
                    "{}. {:<12} ({}, {}{}) {}",
                    i + 1,
                    p.name,
                    p.ptype.name(),
                    kind,
                    dflt,
                    p.desc
                );
                lines.push(line.trim_end_matches(is_text_space).to_string());
            }
        }
        if !spec.example.is_empty() {
            lines.push(String::new());
            lines.push("Example:".to_string());
            lines.push(format!("  tencoin-cli {}", spec.example));
        }
        return Ok(lines.join("\n"));
    }
    let mut lines: Vec<String> = Vec::new();
    for cat in CATEGORIES {
        let mut names: Vec<&Method> = SPECS.iter().filter(|s| s.category == *cat).collect();
        if names.is_empty() {
            continue;
        }
        names.sort_by_key(|s| s.name);
        lines.push(format!("== {cat} =="));
        lines.extend(names.iter().map(|s| usage_line(s)));
        lines.push(String::new());
    }
    lines.push("Use \"help <command>\" for details on one command.".to_string());
    Ok(lines.join("\n"))
}
