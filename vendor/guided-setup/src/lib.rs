//! What a guided installer needs on a Linux host, and nothing about any one program:
//!
//! 1. [`check`]: find out whether this computer can take the program, before asking anything.
//! 2. [`ui`]: ask plain questions, each with a default, or read [`answers`] from a file.
//! 3. [`plan`]: say every change that will be made.
//! 4. [`Setup`]: after a yes, make the changes in order, each one's undo written to a journal
//!    first, so a failed or interrupted run is put back and running again is safe.
//!
//! [`testing`] has a scripted person and a recording host, so an installer's whole run is
//! tested without a terminal and without changing the machine.

pub mod answers;
pub mod check;
mod error;
mod files;
pub mod plan;
mod run;
pub mod system;
pub mod testing;
pub mod ui;

pub use error::{Error, Result};
pub use files::Owner;
pub use plan::{Action, Contents, Plan, Step};
pub use run::{Outcome, Recovered, Run, Setup};
pub use system::{Real, System};
pub use ui::{Terminal, Ui};

/// Compiles the README's example.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
