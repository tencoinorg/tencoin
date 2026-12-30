// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! A [`Faults`] value is passed to the code that writes; at each named point it can make the write stop (`Error`, the caller
//! then drops every object, which is what a dead process leaves behind) or kill the whole process at once (`Abort`, used by the
//! helper program that the tests kill for real). A default [`Faults`] never fires.

use std::cell::Cell;

/// What an armed point does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultAction {
    /// Return [`Injected`] from the operation.
    Error,
    /// `std::process::abort()`: nothing after this point runs (no destructors, no flushes).
    Abort,
}

/// The injected failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Injected(pub String);

impl std::fmt::Display for Injected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "injected fault at {}", self.0)
    }
}
impl std::error::Error for Injected {}

/// A fault plan: fire at the `nth` (1-based) time the point `name` is reached.
#[derive(Debug, Default)]
pub struct Faults {
    plan: Option<(String, u64, FaultAction)>,
    seen: Cell<u64>,
}

impl Faults {
    /// Never fires.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Fire at the `nth` arrival at `name`.
    #[must_use]
    pub fn at(name: &str, nth: u64, action: FaultAction) -> Self {
        Self {
            plan: Some((name.to_string(), nth, action)),
            seen: Cell::new(0),
        }
    }

    /// `TENCOIN_FAULT=name:nth` (abort) or `name:nth:error`; empty or unset: never.
    #[must_use]
    pub fn from_env() -> Self {
        let Ok(v) = std::env::var("TENCOIN_FAULT") else {
            return Self::none();
        };
        let mut it = v.split(':');
        let (Some(name), Some(nth)) = (it.next(), it.next().and_then(|n| n.parse().ok())) else {
            return Self::none();
        };
        let action = if it.next() == Some("error") {
            FaultAction::Error
        } else {
            FaultAction::Abort
        };
        Self::at(name, nth, action)
    }

    /// The point `name` is reached.
    ///
    /// # Errors
    /// [`Injected`] when the plan says so (and the action is `Error`).
    pub fn hit(&self, name: &str) -> Result<(), Injected> {
        if let Some((n, nth, action)) = &self.plan {
            if n == name {
                self.seen.set(self.seen.get().saturating_add(1));
                if self.seen.get() == *nth {
                    return match action {
                        FaultAction::Error => Err(Injected(name.to_string())),
                        FaultAction::Abort => std::process::abort(),
                    };
                }
            }
        }
        Ok(())
    }
}
