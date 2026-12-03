//! A scenario's checks: each a name, an outcome and the evidence it was judged on, printed as
//! JSON lines and saved in the run directory.

use std::fmt::Write as _;
use std::path::PathBuf;

use serde_json::json;

#[derive(Debug)]
pub(crate) struct Checks {
    dir: PathBuf,
    lines: Vec<serde_json::Value>,
    failed: usize,
}

impl Checks {
    pub(crate) fn new(dir: PathBuf) -> Checks {
        Checks {
            dir,
            lines: Vec::new(),
            failed: 0,
        }
    }

    pub(crate) fn add(&mut self, name: &str, pass: bool, evidence: impl Into<String>) {
        let evidence: String = evidence.into();
        if !pass {
            self.failed += 1;
        }
        let line = json!({ "check": name, "pass": pass, "evidence": evidence });
        println!("{line}");
        self.lines.push(line);
    }

    /// Writes `checks.jsonl`; true when every check passed.
    pub(crate) fn finish(&self) -> bool {
        let text: String = self.lines.iter().fold(String::new(), |mut s, l| {
            let _ = writeln!(s, "{l}");
            s
        });
        let _ = std::fs::write(self.dir.join("checks.jsonl"), text);
        println!(
            "{}",
            json!({ "checks": self.lines.len(), "failed": self.failed, "logs": self.dir })
        );
        self.failed == 0 && !self.lines.is_empty()
    }
}
