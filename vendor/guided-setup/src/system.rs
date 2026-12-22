//! Host commands, behind a trait so an installer's sequence is tested without a host.

use std::process::{Command, Stdio};

use crate::{Error, Result};

/// The PATH host commands run with, whatever the caller's was.
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

pub trait System {
    /// Runs `argv` with no input and returns its standard output. A nonzero exit is an error
    /// that carries the last line the command wrote to standard error.
    fn run(&mut self, argv: &[&str]) -> Result<String>;
}

/// This computer.
#[derive(Clone, Copy, Debug, Default)]
pub struct Real;

impl System for Real {
    fn run(&mut self, argv: &[&str]) -> Result<String> {
        let (program, args) = argv.split_first().ok_or("empty command")?;
        let out = Command::new(program)
            .args(args)
            .env("PATH", SAFE_PATH)
            .env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| Error::new(format!("cannot run {program}: {e}")))?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        let err = String::from_utf8_lossy(&out.stderr);
        let why = err.lines().map(str::trim).rfind(|l| !l.is_empty());
        Err(Error::new(format!(
            "{} failed ({}){}",
            argv.join(" "),
            out.status,
            why.map(|w| format!(": {w}")).unwrap_or_default()
        )))
    }
}

/// The effective user id, from `/proc/self/status`.
pub(crate) fn euid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}
